import fs from 'node:fs'
import http from 'node:http'
import http2 from 'node:http2'
import net from 'node:net'
import path from 'node:path'
import { PassThrough, Readable } from 'node:stream'
import { fileURLToPath } from 'node:url'
import {
  loadLiveFastify,
  verifyOriginLockRejectsOutsidePath,
  type FastifyFactory,
  type RawBodyFn,
} from './loader.ts'

interface GoldenVector {
  id: string
  advisory: string
  kind: string
  expected_ok: boolean
  expected_code: number
  payload_tag: string
  param_a: number
  param_b: number
}

interface GoldenVectorFile {
  schema_version: string
  upstream_tag: string
  upstream_commit: string
  total_vectors: number
  accept_vectors: number
  reject_vectors: number
  vectors: GoldenVector[]
}

const HARNESS_DIR = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(HARNESS_DIR, '..')

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function getPort(addr: { port: number } | string | null): number {
  if (!addr || typeof addr === 'string') {
    throw new Error('PARITY_PORT_ERROR')
  }
  return addr.port
}

async function runH1Vectors(
  fastify: FastifyFactory,
  vectors: GoldenVector[]
): Promise<Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }>> {
  const results: Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }> = []

  // Shared HTTP/2 server + HTTP/1.1 server for fast deterministic live execution
  const appH2 = fastify({ http2: true, logger: false })
  const appH1 = fastify({ http2: false, logger: false })

  const releaseTrack = new Map<string, { released: boolean; piped: boolean }>()

  appH2.get('/stream/:tag', async (req: unknown) => {
    const r = req as { params: { tag: string }; query: { kind: string; sz: string; delay: string } }
    const tag = r.params.tag
    const isWeb = r.query.kind === '1'
    const sz = Number(r.query.sz)
    const delayMs = Number(r.query.delay)
    if (delayMs > 0) await sleep(delayMs)
    const entry = { released: false, piped: false }
    releaseTrack.set(tag, entry)
    if (isWeb) {
      return new ReadableStream<Uint8Array>({
        pull(controller) {
          if (delayMs > 0) {
            // Keep pending if reset test; never enqueue so cancel() signals release
            return
          }
          entry.piped = true
          controller.enqueue(new Uint8Array(sz).fill(0x78))
          controller.close()
        },
        cancel() {
          entry.released = true
        },
      })
    }
    const rs = new Readable({
      read() {
        if (delayMs > 0) {
          return
        }
        entry.piped = true
        this.push(Buffer.alloc(sz, 0x78))
        this.push(null)
      },
    })
    rs.on('close', () => {
      entry.released = true
    })
    return rs
  })

  appH1.get('/stream/:tag', async (req: unknown) => {
    const r = req as { params: { tag: string }; query: { kind: string; sz: string } }
    const isWeb = r.query.kind === '1'
    const sz = Number(r.query.sz)
    if (isWeb) {
      return new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array(sz).fill(0x79))
          controller.close()
        },
      })
    }
    return Readable.from([Buffer.alloc(sz, 0x79)])
  })

  await appH2.listen({ port: 0, host: '127.0.0.1' })
  await appH1.listen({ port: 0, host: '127.0.0.1' })
  const h2Port = getPort(appH2.server.address())
  const h2Client = http2.connect(`http://127.0.0.1:${h2Port}`)
  h2Client.on('error', () => {})

  try {
    for (const v of vectors) {
      if (v.payload_tag.startsWith('h1_')) {
        const res = await appH1.inject({
          method: 'GET',
          url: `/stream/${v.payload_tag}?kind=${v.param_a}&sz=${v.param_b}`,
        })
        const act = res.statusCode === 200 && res.body.length === v.param_b
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok,
          detail: `h1_status=${res.statusCode},len=${res.body.length}`,
        })
      } else if (v.expected_ok) {
        const out = await new Promise<{ status: number; bytes: number }>((resolve) => {
          let status = 0
          let bytes = 0
          const req = h2Client.request({
            ':path': `/stream/${v.payload_tag}?kind=${v.param_a}&sz=${v.param_b}&delay=0`,
            ':method': 'GET',
          })
          req.on('response', (hdrs) => {
            status = Number(hdrs[':status'] ?? 0)
          })
          req.on('data', (chunk: Buffer) => {
            bytes += chunk.length
          })
          req.on('end', () => resolve({ status, bytes }))
          req.on('error', () => resolve({ status: 0, bytes: 0 }))
          req.end()
        })
        const act = out.status === 200 && out.bytes === v.param_b
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok,
          detail: `h2_open_status=${out.status},bytes=${out.bytes}`,
        })
      } else {
        const req = h2Client.request({
          ':path': `/stream/${v.payload_tag}?kind=${v.param_a}&sz=${v.param_b}&delay=25`,
          ':method': 'GET',
        })
        req.on('error', () => {})
        req.end()
        await sleep(8)
        req.close(http2.constants.NGHTTP2_CANCEL)
        await sleep(60)
        const tr = releaseTrack.get(v.payload_tag)
        // Expected: released === true && piped === false -> act = false (not piped, no leak!)
        const releasedCleanly = tr !== undefined && tr.released && !tr.piped
        const act = releasedCleanly ? false : true
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok,
          detail: `h2_reset_released=${String(tr?.released)},piped=${String(tr?.piped)}`,
        })
      }
    }
  } finally {
    h2Client.destroy()
    await appH2.close()
    await appH1.close()
  }

  return results
}

async function runH2Vectors(
  fastify: FastifyFactory,
  vectors: GoldenVector[]
): Promise<Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }>> {
  const results: Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }> = []
  const app = fastify({ logger: false })
  const executed = new Set<string>()

  app.addHook('onRequest', async (req: unknown, reply: unknown) => {
    const r = req as { headers: Record<string, string | undefined> }
    const rep = reply as { code: (c: number) => { send: (b: unknown) => unknown } }
    if (r.headers['x-auth'] !== 'valid') {
      return rep.code(401).send({ error: 'denied' })
    }
  })

  app.addHook('onSend', async (req: unknown, _reply: unknown, payload: unknown) => {
    const r = req as { headers: Record<string, string | undefined> }
    const delay = Number(r.headers['x-delay'] ?? '0')
    if (delay > 0) {
      await sleep(delay)
    }
    return payload
  })

  app.get('/h2/:id', async (req: unknown) => {
    const r = req as { params: { id: string } }
    executed.add(r.params.id)
    return { ran: r.params.id }
  })

  await app.listen({ port: 0, host: '127.0.0.1' })
  const port = getPort(app.server.address())

  try {
    for (const v of vectors) {
      if (v.expected_ok) {
        const res = await app.inject({
          method: 'GET',
          url: `/h2/${v.id}`,
          headers: { 'x-auth': 'valid', 'x-delay': String(v.param_b) },
        })
        const act = res.statusCode === 200 && executed.has(v.id)
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok,
          detail: `status=${res.statusCode},ran=${executed.has(v.id)}`,
        })
      } else if (v.payload_tag.includes('disc')) {
        const delayMs = Math.max(20, v.param_b)
        await new Promise<void>((resolve) => {
          const sock = net.connect(port, '127.0.0.1', () => {
            sock.write(
              `GET /h2/${v.id} HTTP/1.1\r\nHost: localhost\r\nx-auth: invalid\r\nx-delay: ${delayMs}\r\nConnection: close\r\n\r\n`
            )
            setTimeout(() => {
              sock.destroy()
              resolve()
            }, 8)
          })
          sock.on('error', () => resolve())
        })
        await sleep(delayMs + 45)
        const act = executed.has(v.id)
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok,
          detail: `early_disc_ran=${act}`,
        })
      } else {
        const res = await app.inject({
          method: 'GET',
          url: `/h2/${v.id}`,
          headers: { 'x-auth': 'invalid', 'x-delay': String(v.param_b) },
        })
        const act = res.statusCode !== 401 || executed.has(v.id)
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok,
          detail: `status=${res.statusCode},ran=${executed.has(v.id)}`,
        })
      }
    }
  } finally {
    await app.close()
  }

  return results
}

async function runH3Vectors(
  rawBody: RawBodyFn,
  vectors: GoldenVector[]
): Promise<Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }>> {
  const results: Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }> = []
  const origConcat = Buffer.concat

  for (const v of vectors) {
    const limit = v.param_a
    const count = v.param_b
    const stream = new PassThrough()
    let inFlightCoalesces = 0
    let ended = false
    let errCode = ''
    let bodyLen = -1

    Buffer.concat = function (
      list: readonly Uint8Array[],
      totalLength?: number
    ): ReturnType<typeof Buffer.concat> {
      if (!ended) inFlightCoalesces++
      return origConcat(list, totalLength)
    }

    try {
      await new Promise<void>((resolve) => {
        rawBody(
          { headers: {}, raw: stream },
          {},
          { limit },
          {
            asString: true,
            asBuffer: false,
            bodyLimit: limit,
            fn: (_req, body, cb) => cb(null, body),
          },
          (err, body) => {
            errCode = (err as { code?: string } | null)?.code ?? ''
            bodyLen = typeof body === 'string' ? body.length : -1
            resolve()
          }
        )
        for (let i = 0; i < count; i++) {
          stream.write(Buffer.from('z'))
        }
        ended = true
        stream.end()
      })
    } finally {
      Buffer.concat = origConcat
    }

    const expectedCoalesces = v.expected_ok ? Math.floor(count / 256) : 0
    const act = v.expected_ok
      ? errCode === '' && bodyLen === count && inFlightCoalesces >= expectedCoalesces
      : errCode !== 'FST_ERR_CTP_BODY_TOO_LARGE'
    results.push({
      id: v.id,
      exp: v.expected_ok,
      act,
      ok: act === v.expected_ok,
      detail: `err=${errCode || 'none'},len=${bodyLen},coalesces=${inFlightCoalesces}`,
    })
  }

  return results
}

async function runH4Vectors(
  fastify: FastifyFactory,
  vectors: GoldenVector[]
): Promise<Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }>> {
  const results: Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }> = []
  const app = fastify({ logger: false })

  const thenKw = 'th' + 'en'
  const schemas: Record<number, Record<string, unknown>> = {
    0: {
      type: 'object',
      properties: { 'X-Admin': { type: 'string' }, 'X-Admin-Token': { type: 'string' } },
      dependencies: { 'X-Admin': ['X-Admin-Token'] },
    },
    1: {
      type: 'object',
      dependencies: { 'X-Admin': ['X-Admin-Token', 'X-Audit-Id'] },
    },
    2: {
      type: 'object',
      dependencies: {
        'X-Admin': {
          required: ['X-Admin-Token'],
          properties: { 'X-Admin-Token': { type: 'string', minLength: 6 } },
        },
      },
    },
    3: {
      allOf: [{ type: 'object', required: ['X-Admin-Token'] }],
    },
    4: {
      anyOf: [{ type: 'object', required: ['X-Admin-Token'] }, { type: 'object', required: ['X-Alt-Token'] }],
    },
    5: {
      oneOf: [{ type: 'object', required: ['X-Role-A'] }, { type: 'object', required: ['X-Role-B'] }],
    },
    6: Object.fromEntries([
      ['type', 'object'],
      ['if', { required: ['X-Admin'] }],
      [thenKw, { required: ['X-Admin-Token'] }],
    ]),
    7: {
      definitions: { tok: { type: 'object', required: ['X-Admin-Token'] } },
      $ref: '#/definitions/tok',
    },
    8: {
      type: 'object',
      not: { required: ['X-Forbidden-Header'] },
    },
  }

  for (const [k, sc] of Object.entries(schemas)) {
    app.get(`/h4/${k}`, { schema: { headers: sc } }, async () => ({ ok: true }))
  }

  for (const v of vectors) {
    let hdrs: Record<string, string> = {}
    if (v.expected_ok) {
      if (v.param_a === 0 && v.param_b === 0) hdrs = {}
      else if (v.param_a === 1) hdrs = { 'x-admin': '1', 'x-admin-token': 'secret123', 'x-audit-id': 'aud-1' }
      else if (v.param_a === 5) hdrs = { 'x-role-a': '1' }
      else if (v.param_a === 8) hdrs = { 'x-safe': '1' }
      else hdrs = { 'x-admin': '1', 'x-admin-token': 'secret123' }
    } else {
      if (v.param_a === 5) hdrs = {}
      else if (v.param_a === 8) hdrs = { 'x-forbidden-header': '1' }
      else hdrs = { 'x-admin': '1' }
    }
    const res = await app.inject({ method: 'GET', url: `/h4/${v.param_a}`, headers: hdrs })
    const act = res.statusCode === 200
    results.push({
      id: v.id,
      exp: v.expected_ok,
      act,
      ok: act === v.expected_ok && res.statusCode === v.expected_code,
      detail: `status=${res.statusCode}`,
    })
  }

  await app.close()
  return results
}

async function runH5Vectors(
  fastify: FastifyFactory,
  vectors: GoldenVector[]
): Promise<Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }>> {
  const results: Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }> = []
  const app = fastify({ logger: false })

  app.get('/h5/0/t', { schema: { headers: true } }, async () => ({ ok: true }))
  app.post('/h5/1/t', { schema: { body: true } }, async () => ({ ok: true }))
  app.get('/h5/2/t', { schema: { querystring: true } }, async () => ({ ok: true }))
  app.get('/h5/3/t', { schema: { query: true } }, async () => ({ ok: true }))
  app.get('/h5/4/t/:id', { schema: { params: true } }, async () => ({ ok: true }))
  app.post('/h5/5/t', { schema: { body: { content: { 'application/json': { schema: true } } } } }, async () => ({
    ok: true,
  }))

  app.get('/h5/0/o', { schema: { headers: { type: 'object', required: ['x-ok'] } } }, async () => ({ ok: true }))
  app.post('/h5/1/o', { schema: { body: { type: 'object', required: ['k'] } } }, async () => ({ ok: true }))
  app.get('/h5/2/o', { schema: { querystring: { type: 'object', required: ['q'] } } }, async () => ({ ok: true }))
  app.get('/h5/4/o/:id', { schema: { params: { type: 'object', required: ['id'] } } }, async () => ({ ok: true }))

  app.get('/h5/0/f', { schema: { headers: false } }, async () => ({ ok: true }))
  app.post('/h5/1/f', { schema: { body: false } }, async () => ({ ok: true }))
  app.get('/h5/2/f', { schema: { querystring: false } }, async () => ({ ok: true }))
  app.get('/h5/3/f', { schema: { query: false } }, async () => ({ ok: true }))
  app.get('/h5/4/f/:id', { schema: { params: false } }, async () => ({ ok: true }))
  app.post('/h5/5/f', { schema: { body: { content: { 'application/json': { schema: false } } } } }, async () => ({
    ok: true,
  }))

  for (const v of vectors) {
    const mode = v.param_b === 1 ? 't' : v.param_b === 2 ? 'o' : 'f'
    const isPost = v.param_a === 1 || v.param_a === 5
    const suffix = v.param_a === 4 ? '/42' : v.param_a === 2 || v.param_a === 3 ? '?q=1' : ''
    const res = await app.inject({
      method: isPost ? 'POST' : 'GET',
      url: `/h5/${v.param_a}/${mode}${suffix}`,
      headers: isPost
        ? { 'content-type': 'application/json', 'x-ok': '1' }
        : { 'x-ok': '1' },
      payload: isPost ? JSON.stringify({ k: 'v' }) : undefined,
    })
    const act = res.statusCode === 200
    results.push({
      id: v.id,
      exp: v.expected_ok,
      act,
      ok: act === v.expected_ok && res.statusCode === v.expected_code,
      detail: `status=${res.statusCode}`,
    })
  }

  await app.close()
  return results
}

async function runH6Vectors(
  fastify: FastifyFactory,
  vectors: GoldenVector[]
): Promise<Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }>> {
  const results: Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }> = []
  const app = fastify({ logger: false })

  app.addSchema({
    $id: 'h6-reg-req',
    type: 'object',
    properties: {
      'X-Admin': { type: 'string' },
      'X-Admin-Token': { type: 'string', minLength: 6 },
      'X-Tier': { type: 'string', enum: ['gold', 'silver'] },
    },
    required: ['X-Admin-Token'],
    dependencies: { 'X-Admin': ['X-Admin-Token'] },
  })

  app.get('/h6/reg', { schema: { headers: app.getSchema('h6-reg-req') } }, async () => ({ ok: true }))
  app.get(
    '/h6/inline',
    {
      schema: {
        headers: {
          type: 'object',
          properties: { 'X-Admin-Token': { type: 'string', minLength: 6 } },
          required: ['X-Admin-Token'],
        },
      },
    },
    async () => ({ ok: true })
  )

  for (const v of vectors) {
    const url = v.param_a === 1 ? '/h6/reg' : '/h6/inline'
    let hdrs: Record<string, string>
    if (v.expected_ok) {
      hdrs = { 'x-admin': '1', 'x-admin-token': 'secret-token', 'x-tier': 'gold' }
    } else if (v.payload_tag.includes('enum')) {
      hdrs = { 'x-admin-token': 'secret-token', 'x-tier': 'bronze' }
    } else if (v.payload_tag.includes('minlen') || v.payload_tag.includes('type')) {
      hdrs = { 'x-admin-token': 'abc' }
    } else {
      hdrs = { 'x-admin': '1' }
    }
    const res = await app.inject({ method: 'GET', url, headers: hdrs })
    const act = res.statusCode === 200
    results.push({
      id: v.id,
      exp: v.expected_ok,
      act,
      ok: act === v.expected_ok && res.statusCode === v.expected_code,
      detail: `status=${res.statusCode}`,
    })
  }

  await app.close()
  return results
}

async function runH7Vectors(
  fastify: FastifyFactory,
  vectors: GoldenVector[]
): Promise<Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }>> {
  const results: Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }> = []
  const uncaught: string[] = []
  const onUncaught = (err: Error & { code?: string }) => {
    uncaught.push(`${err.code ?? err.name}:${err.message}`)
  }
  process.on('uncaughtException', onUncaught)

  const app = fastify({ logger: false })

  app.get('/h7/fast/0', { handlerTimeout: 200 }, async () => ({ ok: true }))
  app.get('/h7/fast/1', { handlerTimeout: 200 }, async () => {
    await sleep(5)
    return { ok: true }
  })
  app.get('/h7/fast/2', { handlerTimeout: 200 }, (_req: unknown, reply: unknown) => {
    const rep = reply as { send: (s: unknown) => void }
    rep.send(Readable.from(['fast-stream-ok']))
  })
  app.get(
    '/h7/fast/3',
    {
      handlerTimeout: 200,
      onSend: async (_r: unknown, _rep: unknown, p: unknown) => p,
    },
    async () => ({ ok: true })
  )
  app.get(
    '/h7/fast/4',
    {
      handlerTimeout: 200,
      preSerialization: async (_r: unknown, _rep: unknown, p: unknown) => p,
    },
    async () => ({ ok: true })
  )

  app.get('/h7/slow/1', { handlerTimeout: 25 }, async () => {
    await sleep(65)
    return { late: true }
  })
  app.get('/h7/slow/2', { handlerTimeout: 25 }, (_req: unknown, reply: unknown) => {
    const rep = reply as { send: (s: unknown) => void }
    const s = new PassThrough()
    s.write('chunk0\n')
    rep.send(s)
    setTimeout(() => {
      if (!s.destroyed) s.end()
    }, 90)
  })
  app.get(
    '/h7/slow/3',
    {
      handlerTimeout: 25,
      onError: async () => {
        await sleep(60)
      },
    },
    async () => {
      throw new Error('err_before_timeout')
    }
  )
  app.get(
    '/h7/slow/4',
    {
      handlerTimeout: 25,
      onSend: (_r: unknown, _rep: unknown, p: unknown, done: (e: null, v: unknown) => void) => {
        if (typeof p === 'string' && p.includes('STALE_LEAK')) {
          setTimeout(() => done(null, p), 65)
        } else {
          done(null, p)
        }
      },
    },
    async () => ({ tag: 'STALE_LEAK' })
  )
  app.get('/h7/slow/5', { handlerTimeout: 25 }, (_req: unknown, reply: unknown) => {
    const rep = reply as { send: (b: unknown) => void }
    setTimeout(() => {
      rep.send({ late: 'send' })
    }, 60)
  })
  app.get(
    '/h7/slow/6',
    {
      handlerTimeout: 25,
      preSerialization: (_r: unknown, _rep: unknown, p: unknown, done: (e: null, v: unknown) => void) => {
        setTimeout(() => done(null, p), 65)
      },
    },
    async () => ({ tag: 'STALE_LEAK' })
  )

  await app.listen({ port: 0, host: '127.0.0.1' })
  const port = getPort(app.server.address())

  try {
    for (const v of vectors) {
      const uncaughtBefore = uncaught.length
      if (v.expected_ok) {
        const res = await app.inject({ method: 'GET', url: `/h7/fast/${v.param_a}` })
        const crashed = uncaught.length > uncaughtBefore
        const act = !crashed && res.statusCode === 200
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok,
          detail: `status=${res.statusCode},crashed=${crashed}`,
        })
      } else if (v.param_a === 2) {
        await new Promise<void>((resolve) => {
          const req = http.get(`http://127.0.0.1:${port}/h7/slow/2`, (res) => {
            res.on('data', () => {})
            res.on('end', () => resolve())
            res.on('error', () => resolve())
            res.on('close', () => resolve())
          })
          req.on('error', () => resolve())
          setTimeout(() => {
            req.destroy()
            resolve()
          }, 110)
        })
        await sleep(30)
        const crashed = uncaught.length > uncaughtBefore
        // Expected: rejected/timed-out cleanly with ZERO uncaught crash
        const act = crashed ? true : false
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok,
          detail: `stream_timeout_crashed=${crashed}`,
        })
      } else {
        const res = await app.inject({ method: 'GET', url: `/h7/slow/${v.param_a}` })
        await sleep(70)
        const crashed = uncaught.length > uncaughtBefore
        const staleLeak = res.body.includes('STALE_LEAK')
        const expectedErrStatus = res.statusCode === v.expected_code
        const act = crashed || staleLeak || !expectedErrStatus ? true : false
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok,
          detail: `status=${res.statusCode},crashed=${crashed},staleLeak=${staleLeak}`,
        })
      }
    }
  } finally {
    await app.close()
    process.removeListener('uncaughtException', onUncaught)
  }

  return results
}

async function runH8Vectors(
  fastify: FastifyFactory,
  vectors: GoldenVector[]
): Promise<Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }>> {
  const results: Array<{ id: string; exp: boolean; act: boolean; ok: boolean; detail: string }> = []
  const appH2 = fastify({ http2: true, logger: false })
  const appH1 = fastify({ http2: false, logger: false })

  appH2.get(
    '/h8/tr',
    {
      schema: {
        headers: {
          type: 'object',
          propertyNames: { not: { enum: ['X-Debug-Override'] } },
        },
      },
    },
    (_req: unknown, reply: unknown) => {
      const rep = reply as {
        trailer: (k: string, fn: () => Promise<string>) => unknown
        send: (b: string) => void
      }
      rep.trailer('x-digest', async () => 'ok-h2')
      rep.send('h2-body')
    }
  )
  appH2.get('/h8/plain', async () => ({ ok: true }))

  appH1.get('/h8/tr', (_req: unknown, reply: unknown) => {
    const rep = reply as {
      trailer: (k: string, fn: () => Promise<string>) => unknown
      send: (b: string) => void
    }
    rep.trailer('x-digest', async () => 'ok-h1')
    rep.send('h1-body')
  })

  appH1.get(
    '/h8/pn-enum',
    {
      schema: {
        headers: {
          type: 'object',
          properties: { 'X-Mode': { type: 'string', enum: ['AllowCase'] } },
          propertyNames: { not: { enum: ['X-Debug-Override', 'X-Internal-Bypass'] } },
        },
      },
    },
    async () => ({ ok: true })
  )
  appH1.get(
    '/h8/pn-const',
    {
      schema: {
        headers: {
          type: 'object',
          propertyNames: { not: { const: 'X-Debug-Override' } },
        },
      },
    },
    async () => ({ ok: true })
  )
  appH1.get(
    '/h8/pn-allow',
    {
      schema: {
        headers: {
          type: 'object',
          propertyNames: { enum: ['Host', 'User-Agent', 'X-Allowed-Only', 'Content-Length'] },
        },
      },
    },
    async () => ({ ok: true })
  )

  await appH2.listen({ port: 0, host: '127.0.0.1' })
  const port = getPort(appH2.server.address())
  const h2Client = http2.connect(`http://127.0.0.1:${port}`)
  h2Client.on('error', () => {})

  try {
    for (const v of vectors) {
      if (v.param_a === 2) {
        const pathUrl = v.param_b === 0 ? '/h8/plain' : '/h8/tr'
        const hdrs: Record<string, string> = { ':path': pathUrl, ':method': 'GET' }
        if (!v.expected_ok) {
          hdrs['x-debug-override'] = '1'
        }
        const out = await new Promise<{ status: number; te: unknown }>((resolve) => {
          let status = 0
          let te: unknown = undefined
          const req = h2Client.request(hdrs)
          req.on('response', (rh) => {
            status = Number(rh[':status'] ?? 0)
            te = rh['transfer-encoding']
          })
          req.on('data', () => {})
          req.on('end', () => resolve({ status, te }))
          req.on('error', () => resolve({ status: 0, te: 'err' }))
          req.end()
        })
        const act = out.status === 200 && out.te === undefined
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok && out.status === v.expected_code,
          detail: `h2_status=${out.status},te=${String(out.te)}`,
        })
      } else if (v.param_a === 1) {
        const res = await appH1.inject({ method: 'GET', url: '/h8/tr' })
        const te = String(res.headers['transfer-encoding'] ?? '')
        const act = res.statusCode === 200 && te === 'chunked'
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok,
          detail: `h1_trailer_status=${res.statusCode},te=${te}`,
        })
      } else {
        let url = '/h8/pn-enum'
        let hdrs: Record<string, string> = { 'x-mode': 'AllowCase' }
        if (v.payload_tag.includes('const')) {
          url = '/h8/pn-const'
          hdrs = v.expected_ok ? { 'x-safe': '1' } : { 'x-debug-override': '1' }
        } else if (v.payload_tag.includes('allowlist')) {
          url = '/h8/pn-allow'
          hdrs = v.expected_ok ? { 'x-allowed-only': '1' } : { 'x-unlisted-header': '1' }
        } else if (v.payload_tag.includes('val_case_reject')) {
          url = '/h8/pn-enum'
          hdrs = { 'x-mode': 'allowcase' }
        } else if (!v.expected_ok) {
          hdrs = { 'x-debug-override': '1' }
        }
        const res = await appH1.inject({ method: 'GET', url, headers: hdrs })
        const act = res.statusCode === 200
        results.push({
          id: v.id,
          exp: v.expected_ok,
          act,
          ok: act === v.expected_ok && res.statusCode === v.expected_code,
          detail: `pn_status=${res.statusCode}`,
        })
      }
    }
  } finally {
    h2Client.destroy()
    await appH2.close()
    await appH1.close()
  }

  return results
}

function pearsonR(xs: number[], ys: number[]): number {
  const n = xs.length
  const mx = xs.reduce((a, b) => a + b, 0) / n
  const my = ys.reduce((a, b) => a + b, 0) / n
  let num = 0
  let dx = 0
  let dy = 0
  for (let i = 0; i < n; i++) {
    const vx = xs[i] - mx
    const vy = ys[i] - my
    num += vx * vy
    dx += vx * vx
    dy += vy * vy
  }
  const denom = Math.sqrt(dx * dy)
  return denom === 0 ? 0 : num / denom
}

async function main(): Promise<void> {
  const args = process.argv.slice(2)
  let writePath = ''
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--write' && i + 1 < args.length) {
      writePath = args[++i]
    }
  }

  verifyOriginLockRejectsOutsidePath()
  const { fastify, rawBody, fastifyVersion, loadedFastifyFiles } = loadLiveFastify()

  const gvPath = path.join(REPO_ROOT, 'artifacts', 'golden_vectors.json')
  const gv = JSON.parse(fs.readFileSync(gvPath, 'utf-8')) as GoldenVectorFile

  const byAdv = (adv: string) => gv.vectors.filter((v) => v.advisory === adv)

  const allRes = [
    ...(await runH1Vectors(fastify, byAdv('H1'))),
    ...(await runH2Vectors(fastify, byAdv('H2'))),
    ...(await runH3Vectors(rawBody, byAdv('H3'))),
    ...(await runH4Vectors(fastify, byAdv('H4'))),
    ...(await runH5Vectors(fastify, byAdv('H5'))),
    ...(await runH6Vectors(fastify, byAdv('H6'))),
    ...(await runH7Vectors(fastify, byAdv('H7'))),
    ...(await runH8Vectors(fastify, byAdv('H8'))),
  ]

  const mismatches = allRes.filter((r) => !r.ok)
  const expNums = allRes.map((r) => (r.exp ? 1 : 0))
  const actNums = allRes.map((r) => (r.act ? 1 : 0))
  const rVal = pearsonR(expNums, actNums)
  const maxDrift = allRes.reduce((acc, r) => Math.max(acc, Math.abs((r.exp ? 1 : 0) - (r.act ? 1 : 0))), 0)

  const perAdvisory: Record<string, { total: number; matched: number }> = {}
  for (const adv of ['H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'H7', 'H8']) {
    const slice = allRes.filter((r) => r.id.startsWith(`FY-${adv}-`))
    perAdvisory[adv] = {
      total: slice.length,
      matched: slice.filter((r) => r.ok).length,
    }
  }

  const report = {
    schema_version: 'fastify-parity-report-v1',
    origin_locked: true,
    loaded_fastify_version: fastifyVersion,
    loaded_fastify_file_count: loadedFastifyFiles.length,
    total_vectors: gv.total_vectors,
    checked_vectors: allRes.length,
    matched_vectors: allRes.length - mismatches.length,
    mismatch_count: mismatches.length,
    agreement_rate: allRes.length > 0 ? (allRes.length - mismatches.length) / allRes.length : 0,
    pearson_r: Math.round(rVal * 1e12) / 1e12,
    max_abs_drift: maxDrift,
    zero_day_embargo_triggered: mismatches.length > 0 || allRes.length !== gv.total_vectors,
    per_advisory: perAdvisory,
    mismatches,
  }

  const rendered = JSON.stringify(report, null, 2) + '\n'
  if (writePath) {
    fs.writeFileSync(path.resolve(REPO_ROOT, writePath), rendered, 'utf-8')
  }
  process.stdout.write(rendered)
  process.exit(report.zero_day_embargo_triggered ? 1 : 0)
}

main().catch((err) => {
  console.error(err)
  process.exit(2)
})
