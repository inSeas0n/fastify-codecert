import http from 'node:http'
import http2 from 'node:http2'
import net from 'node:net'
import { PassThrough, Readable } from 'node:stream'
import { loadLiveFastify, verifyOriginLockRejectsOutsidePath, type FastifyFactory, type RawBodyFn } from './loader.ts'

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function getPort(addr: { port: number } | string | null): number {
  if (!addr || typeof addr === 'string') {
    throw new Error('UNEXPECTED_WITNESS_RUNTIME_ERROR: expected TCP port address')
  }
  return addr.port
}

interface CaseResult {
  caseId: string
  token: string
  src: string
  failures: string[]
}

/**
 * H1 (CVE-2026-154395 / GHSA-7qrp-hgc9-5878): HTTP/2 RST_STREAM payload release
 * Tests BOTH Node Readable stream (sendStream) AND Web ReadableStream (sendWebStream).
 */
async function checkH1(fastify: FastifyFactory): Promise<CaseResult> {
  const failures: string[] = []
  const app = fastify({ http2: true, logger: false })

  let nodeStreamDestroyed = false
  let nodeStreamEntered = false
  let webStreamCanceled = false
  let webStreamEntered = false

  app.get('/h1-node', async () => {
    await sleep(35)
    nodeStreamEntered = true
    const stream = new Readable({
      read() {
        // Keep open indefinitely until destroyed by Fastify
      },
    })
    stream.on('close', () => {
      nodeStreamDestroyed = true
    })
    return stream
  })

  app.get('/h1-web', async () => {
    await sleep(35)
    webStreamEntered = true
    return new ReadableStream<Uint8Array>({
      pull() {
        // Keep open indefinitely until canceled by Fastify
      },
      cancel() {
        webStreamCanceled = true
      },
    })
  })

  await app.listen({ port: 0, host: '127.0.0.1' })
  const port = getPort(app.server.address())
  const client = http2.connect(`http://127.0.0.1:${port}`)
  client.on('error', () => {})

  try {
    // Clause 1: Node stream sent after HTTP/2 RST_STREAM
    const req1 = client.request({ ':path': '/h1-node', ':method': 'GET' })
    req1.on('error', () => {})
    req1.end()
    await sleep(10)
    req1.close(http2.constants.NGHTTP2_CANCEL)
    await sleep(90)
    if (!nodeStreamEntered) {
      failures.push('clause1_node_stream_handler_did_not_run')
    } else if (!nodeStreamDestroyed) {
      failures.push('clause1_node_stream_leaked_after_h2_reset')
    }

    // Clause 2: Web ReadableStream sent after HTTP/2 RST_STREAM
    const req2 = client.request({ ':path': '/h1-web', ':method': 'GET' })
    req2.on('error', () => {})
    req2.end()
    await sleep(10)
    req2.close(http2.constants.NGHTTP2_CANCEL)
    await sleep(90)
    if (!webStreamEntered) {
      failures.push('clause2_web_stream_handler_did_not_run')
    } else if (!webStreamCanceled) {
      failures.push('clause2_web_stream_leaked_after_h2_reset')
    }
  } finally {
    client.destroy()
    await app.close()
  }

  return {
    caseId: 'H1',
    token: 'WITNESS_H1_HTTP2_STREAM_RESET_PAYLOAD_LEAK',
    src: 'third_party/fastify/lib/reply.js',
    failures,
  }
}

/**
 * H2 (CVE-2026-133326 / GHSA-xf8g-mcp2-r5vm): Early client disconnect authentication bypass
 */
async function checkH2(fastify: FastifyFactory): Promise<CaseResult> {
  const failures: string[] = []
  const app = fastify({ logger: false })
  let handlerExecuted = false

  app.addHook('onRequest', async (_req: unknown, reply: unknown) => {
    const rep = reply as { code: (c: number) => { send: (b: unknown) => unknown } }
    return rep.code(401).send({ error: 'unauthorized' })
  })

  app.addHook('onSend', async (_req: unknown, _reply: unknown, payload: unknown) => {
    await sleep(45)
    return payload
  })

  app.get('/protected', async () => {
    handlerExecuted = true
    return { secret: 'admin_action_executed' }
  })

  await app.listen({ port: 0, host: '127.0.0.1' })
  const port = getPort(app.server.address())

  try {
    await new Promise<void>((resolve) => {
      const sock = net.connect(port, '127.0.0.1', () => {
        sock.write('GET /protected HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        setTimeout(() => {
          sock.destroy()
          resolve()
        }, 12)
      })
      sock.on('error', () => resolve())
    })
    await sleep(100)
    if (handlerExecuted) {
      failures.push('clause1_protected_handler_executed_after_early_disconnect')
    }
  } finally {
    await app.close()
  }

  return {
    caseId: 'H2',
    token: 'WITNESS_H2_EARLY_DISCONNECT_AUTH_BYPASS',
    src: 'third_party/fastify/lib/reply.js',
    failures,
  }
}

/**
 * H3 (CVE-2026-135218 / GHSA-5jx6-q7gq-p2vm): Tiny-chunk body memory amplification
 * Deterministically observes live in-flight Buffer.concat coalescing before stream end.
 */
async function checkH3(rawBody: RawBodyFn): Promise<CaseResult> {
  const failures: string[] = []
  const stream = new PassThrough()
  const origConcat = Buffer.concat
  let inFlightCoalesces = 0
  let streamEnded = false

  const wrappedConcat: typeof Buffer.concat = function (
    list: readonly Uint8Array[],
    totalLength?: number
  ): ReturnType<typeof Buffer.concat> {
    if (!streamEnded) {
      inFlightCoalesces++
    }
    return origConcat(list, totalLength)
  }

  let doneErr: unknown = null
  let doneBody: unknown = null
  const finished = new Promise<void>((resolve) => {
    Buffer.concat = wrappedConcat
    try {
      rawBody(
        { headers: {}, raw: stream },
        {},
        { limit: 1024 },
        {
          asString: true,
          asBuffer: false,
          bodyLimit: 1024,
          fn: (_req, body, cb) => cb(null, body),
        },
        (err, body) => {
          doneErr = err
          doneBody = body
          resolve()
        }
      )
      for (let i = 0; i < 600; i++) {
        stream.write(Buffer.from('a'))
      }
      streamEnded = true
      stream.end()
    } finally {
      Buffer.concat = origConcat
    }
  })

  await finished
  if (doneErr != null) {
    failures.push(`clause1_unexpected_rawbody_error:${String(doneErr)}`)
  }
  if (inFlightCoalesces < 2) {
    failures.push(`clause2_tiny_chunks_not_coalesced_in_flight:coalesces=${inFlightCoalesces}`)
  }
  if (typeof doneBody !== 'string' || doneBody.length !== 600) {
    failures.push(`clause3_coalesced_body_length_mismatch:${String(typeof doneBody)}`)
  }

  return {
    caseId: 'H3',
    token: 'WITNESS_H3_TINY_CHUNK_MEMORY_AMPLIFICATION',
    src: 'third_party/fastify/lib/content-type-parser.js',
    failures,
  }
}

/**
 * H4 (CVE-2026-84428 / GHSA-9q9j-q6p8-xq58): Incomplete header schema case normalization
 * Tests Draft 7 `dependencies` AND nested `allOf` canonical-case header constraints.
 */
async function checkH4(fastify: FastifyFactory): Promise<CaseResult> {
  const failures: string[] = []
  const app = fastify({ logger: false })

  app.get(
    '/h4-dep',
    {
      schema: {
        headers: {
          type: 'object',
          properties: { 'X-Admin': { type: 'string' }, 'X-Admin-Token': { type: 'string' } },
          dependencies: { 'X-Admin': ['X-Admin-Token'] },
        },
      },
    },
    async () => ({ ok: true })
  )

  app.get(
    '/h4-allof',
    {
      schema: {
        headers: {
          allOf: [{ type: 'object', not: { required: ['X-Nested-Secret'] } }],
        },
      },
    },
    async () => ({ ok: true })
  )

  const res1 = await app.inject({ method: 'GET', url: '/h4-dep', headers: { 'x-admin': '1' } })
  if (res1.statusCode !== 400) {
    failures.push(`clause1_dependencies_header_bypass:status=${res1.statusCode}`)
  }

  const res2 = await app.inject({
    method: 'GET',
    url: '/h4-allof',
    headers: { 'x-nested-secret': 'bypass' },
  })
  if (res2.statusCode !== 400) {
    failures.push(`clause2_nested_allof_header_bypass:status=${res2.statusCode}`)
  }

  await app.close()
  return {
    caseId: 'H4',
    token: 'WITNESS_H4_HEADER_SCHEMA_CASE_BYPASS',
    src: 'third_party/fastify/lib/validation.js',
    failures,
  }
}

/**
 * H5 (CVE-2026-84469 / GHSA-hwr6-493r-vm6h + ad3c4b1486e0): Boolean `false` request schemas skipped
 * Tests `headers: false`, `query: false` alias, AND `body.content['application/json'].schema = false`.
 */
async function checkH5(fastify: FastifyFactory): Promise<CaseResult> {
  const failures: string[] = []
  // Isolate headers/query routes on app1 so body.content=false registration failure on app2
  // never skips verifying clause1 (`headers: false`) and clause2 (`query: false`).
  const app1 = fastify({ logger: false })
  app1.get('/h5-headers', { schema: { headers: false } }, async () => ({ ok: true }))
  app1.get('/h5-query', { schema: { query: false } }, async () => ({ ok: true }))
  const r1 = await app1.inject({ method: 'GET', url: '/h5-headers' })
  if (r1.statusCode !== 400) {
    failures.push(`clause1_headers_false_bypass:status=${r1.statusCode}`)
  }
  const r2 = await app1.inject({ method: 'GET', url: '/h5-query?a=1' })
  if (r2.statusCode !== 400) {
    failures.push(`clause2_query_alias_false_bypass:status=${r2.statusCode}`)
  }
  await app1.close()

  const app2 = fastify({ logger: false })
  let bodyContentRegistered = true
  try {
    app2.post(
      '/h5-body-content',
      {
        schema: {
          body: {
            content: {
              'application/json': { schema: false },
            },
          },
        },
      },
      async () => ({ ok: true })
    )
    await app2.ready()
  } catch (err) {
    const code = (err as { code?: string })?.code ?? String(err)
    bodyContentRegistered = false
    failures.push(`clause3_body_content_false_rejected_at_register:${code}`)
  }

  if (bodyContentRegistered) {
    const r3 = await app2.inject({
      method: 'POST',
      url: '/h5-body-content',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({ x: 1 }),
    })
    if (r3.statusCode !== 400) {
      failures.push(`clause3_body_content_false_bypass:status=${r3.statusCode}`)
    }
  }

  await app2.close()
  return {
    caseId: 'H5',
    token: 'WITNESS_H5_BOOLEAN_FALSE_SCHEMA_BYPASS',
    src: 'third_party/fastify/lib/validation.js',
    failures,
  }
}

/**
 * H6 (CVE-2026-147708 / GHSA-5qj4-j8jg-phhx): Header schema with registered root `$id` bypass
 */
async function checkH6(fastify: FastifyFactory): Promise<CaseResult> {
  const failures: string[] = []
  const app = fastify({ logger: false })

  app.addSchema({
    $id: 'h6-admin-headers',
    type: 'object',
    properties: {
      'X-Admin': { type: 'string' },
      'X-Admin-Token': { type: 'string', minLength: 8 },
    },
    dependencies: {
      'X-Admin': ['X-Admin-Token'],
    },
  })

  app.get('/h6-id', { schema: { headers: app.getSchema('h6-admin-headers') } }, async () => ({
    ok: true,
  }))

  const r1 = await app.inject({ method: 'GET', url: '/h6-id', headers: { 'x-admin': 'true' } })
  if (r1.statusCode !== 400) {
    failures.push(`clause1_registered_id_header_dep_bypass:status=${r1.statusCode}`)
  }

  const r2 = await app.inject({
    method: 'GET',
    url: '/h6-id',
    headers: { 'x-admin': 'true', 'x-admin-token': 'short' },
  })
  if (r2.statusCode !== 400) {
    failures.push(`clause2_registered_id_header_prop_bypass:status=${r2.statusCode}`)
  }

  await app.close()
  return {
    caseId: 'H6',
    token: 'WITNESS_H6_REGISTERED_ID_HEADER_BYPASS',
    src: 'third_party/fastify/lib/validation.js',
    failures,
  }
}

/**
 * H7 (CVE-2026-147697 + CVE-2026-120216): handlerTimeout crashes on streaming & pending hooks
 * Uses scoped `process.on('uncaughtException')` so reverted timer throws are caught cleanly!
 */
async function checkH7(fastify: FastifyFactory): Promise<CaseResult> {
  const failures: string[] = []
  const uncaughtErrors: string[] = []
  const onUncaught = (err: Error & { code?: string }) => {
    uncaughtErrors.push(`${err.code ?? err.name}:${err.message}`)
  }
  process.on('uncaughtException', onUncaught)

  const app = fastify({ logger: false })

  // Clause 1: Streaming response with headersSent=true when handlerTimeout fires
  app.get('/h7-stream', { handlerTimeout: 35 }, (_req: unknown, reply: unknown) => {
    const rep = reply as { send: (s: unknown) => void }
    const stream = new PassThrough()
    stream.write('initial-chunk\n')
    rep.send(stream)
    setTimeout(() => {
      if (!stream.destroyed) {
        stream.end()
      }
    }, 120)
  })

  // Clause 2: handlerTimeout fires while async onError hook is running
  app.get(
    '/h7-onerror',
    {
      handlerTimeout: 30,
      onError: async () => {
        await sleep(80)
      },
    },
    async () => {
      throw new Error('trigger_onerror')
    }
  )

  // Clause 3: Callback-style onSend hook completes after handlerTimeout took over
  let staleOnSendPayloadLeaked = false
  app.get(
    '/h7-stale-onsend',
    {
      handlerTimeout: 30,
      onSend: (_req: unknown, _reply: unknown, payload: unknown, done: (e: null, p: unknown) => void) => {
        if (typeof payload === 'string' && payload.includes('SECRET_HANDLER_DATA')) {
          setTimeout(() => {
            done(null, payload)
          }, 80)
        } else {
          done(null, payload)
        }
      },
    },
    async () => ({ secret: 'SECRET_HANDLER_DATA' })
  )

  await app.listen({ port: 0, host: '127.0.0.1' })
  const port = getPort(app.server.address())

  try {
    // Run Clause 1 (live HTTP stream)
    await new Promise<void>((resolve) => {
      const req = http.get(`http://127.0.0.1:${port}/h7-stream`, (res) => {
        res.on('data', () => {})
        res.on('end', () => resolve())
        res.on('error', () => resolve())
        res.on('close', () => resolve())
      })
      req.on('error', () => resolve())
      setTimeout(() => {
        req.destroy()
        resolve()
      }, 150)
    })
    await sleep(40)

    // Run Clause 2 (onError timeout)
    const r2 = await app.inject({ method: 'GET', url: '/h7-onerror' })
    if (r2.statusCode !== 500) {
      failures.push(`clause2_onerror_unexpected_status:${r2.statusCode}`)
    }
    await sleep(40)

    // Run Clause 3 (stale callback onSend after timeout)
    const r3 = await app.inject({ method: 'GET', url: '/h7-stale-onsend' })
    if (r3.body.includes('SECRET_HANDLER_DATA')) {
      staleOnSendPayloadLeaked = true
    }
    await sleep(95)

    if (uncaughtErrors.length > 0) {
      failures.push(`clause1_2_uncaught_timeout_exception:${uncaughtErrors.join('|')}`)
    }
    if (staleOnSendPayloadLeaked) {
      failures.push('clause3_stale_onsend_payload_leaked_in_timeout_response')
    }
  } finally {
    await app.close()
    process.removeListener('uncaughtException', onUncaught)
  }

  return {
    caseId: 'H7',
    token: 'WITNESS_H7_HANDLER_TIMEOUT_UNCAUGHT_DOS',
    src: 'third_party/fastify/lib/route.js',
    failures,
  }
}

/**
 * H8 (CVE-2026-92081 + CVE-2026-107832): HTTP/2 trailer Transfer-Encoding crash & propertyNames case
 */
async function checkH8(fastify: FastifyFactory): Promise<CaseResult> {
  const failures: string[] = []
  const uncaughtErrors: string[] = []
  const onUncaught = (err: Error & { code?: string }) => {
    uncaughtErrors.push(`${err.code ?? err.name}:${err.message}`)
  }
  process.on('uncaughtException', onUncaught)

  // Clause 1: HTTP/2 route with reply.trailer()
  const appH2 = fastify({ http2: true, logger: false })
  appH2.get('/h8-trailer', (_req: unknown, reply: unknown) => {
    const rep = reply as {
      trailer: (k: string, fn: () => Promise<string>) => unknown
      send: (b: string) => void
    }
    rep.trailer('x-checksum', async () => 'sha256-ok')
    rep.send('hello-h2-trailer')
  })

  await appH2.listen({ port: 0, host: '127.0.0.1' })
  const port = getPort(appH2.server.address())
  const client = http2.connect(`http://127.0.0.1:${port}`)
  client.on('error', () => {})

  try {
    const h2Outcome = await new Promise<{ status: number; body: string; te: unknown; err: string | null }>((resolve) => {
      let status = 0
      let te: unknown = undefined
      let body = ''
      let settled = false
      const finish = (err: string | null) => {
        if (!settled) {
          settled = true
          resolve({ status, body, te, err })
        }
      }
      const req = client.request({ ':path': '/h8-trailer', ':method': 'GET' })
      req.on('response', (hdrs) => {
        status = Number(hdrs[':status'] ?? 0)
        te = hdrs['transfer-encoding']
      })
      req.on('data', (chunk: Buffer) => {
        body += chunk.toString('utf-8')
      })
      req.on('end', () => finish(null))
      req.on('error', (e) => finish(String(e)))
      req.end()
      setTimeout(() => finish('timeout'), 150)
    })

    if (h2Outcome.err !== null || h2Outcome.status !== 200 || h2Outcome.te !== undefined) {
      failures.push(
        `clause1_h2_trailer_failed:status=${h2Outcome.status},te=${String(h2Outcome.te)},err=${String(h2Outcome.err)}`
      )
    }
    if (uncaughtErrors.length > 0) {
      failures.push(`clause1_h2_trailer_uncaught:${uncaughtErrors.join('|')}`)
    }
  } finally {
    client.destroy()
    await appH2.close()
    process.removeListener('uncaughtException', onUncaught)
  }

  // Clause 2: propertyNames canonical-case enum & const deny-list
  const appPn = fastify({ logger: false })
  appPn.get(
    '/h8-pn',
    {
      schema: {
        headers: {
          type: 'object',
          propertyNames: { not: { enum: ['X-Debug-Override'] } },
        },
      },
    },
    async () => ({ ok: true })
  )
  const rPn = await appPn.inject({
    method: 'GET',
    url: '/h8-pn',
    headers: { 'x-debug-override': '1' },
  })
  if (rPn.statusCode !== 400) {
    failures.push(`clause2_property_names_enum_bypass:status=${rPn.statusCode}`)
  }
  await appPn.close()

  return {
    caseId: 'H8',
    token: 'WITNESS_H8_HTTP2_TRAILER_AND_PROPNAMES_BYPASS',
    src: 'third_party/fastify/lib/reply.js',
    failures,
  }
}

/**
 * M1 (Structural Mutant): Oversized chunked body without Content-Length bypassing bodyLimit
 */
async function checkM1(rawBody: RawBodyFn): Promise<CaseResult> {
  const failures: string[] = []
  const stream = new PassThrough()
  let gotErrCode = ''

  await new Promise<void>((resolve) => {
    rawBody(
      { headers: {}, raw: stream },
      {},
      { limit: 64 },
      {
        asString: true,
        asBuffer: false,
        bodyLimit: 64,
        fn: (_req, body, cb) => cb(null, body),
      },
      (err) => {
        gotErrCode = (err as { code?: string } | null)?.code ?? ''
        resolve()
      }
    )
    stream.write(Buffer.alloc(32, 0x61))
    stream.write(Buffer.alloc(33, 0x62))
    stream.end()
  })

  if (gotErrCode !== 'FST_ERR_CTP_BODY_TOO_LARGE') {
    failures.push(`clause1_oversized_chunked_body_bypassed_limit:code=${gotErrCode || 'ACCEPTED'}`)
  }

  return {
    caseId: 'M1',
    token: 'WITNESS_M1_BODYLIMIT_STREAM_OVERFLOW_MUTANT',
    src: 'third_party/fastify/lib/content-type-parser.js',
    failures,
  }
}

/**
 * M2 (Structural Mutant): `required` header keys skipping lowercasing inside `lowerCaseHeadersSchema`
 */
async function checkM2(fastify: FastifyFactory): Promise<CaseResult> {
  const failures: string[] = []
  const app = fastify({ logger: false })

  // Clause 1 (security bypass): negated `not: { required: ['X-Forbidden-Header'] }`.
  // When M2 drops `.toLowerCase()` on `required`, Node.js lowercased `x-forbidden-header`
  // fails to match `'X-Forbidden-Header'`, so `not` evaluates to true and accepts the request!
  app.get(
    '/m2-not-req',
    {
      schema: {
        headers: {
          type: 'object',
          not: { required: ['X-Forbidden-Header'] },
        },
      },
    },
    async () => ({ ok: true })
  )

  // Clause 2 (false rejection of valid request): positive `required: ['X-Api-Key']`.
  app.get(
    '/m2-req',
    {
      schema: {
        headers: {
          type: 'object',
          properties: { 'X-Api-Key': { type: 'string' } },
          required: ['X-Api-Key'],
        },
      },
    },
    async () => ({ ok: true })
  )

  const resNotReq = await app.inject({
    method: 'GET',
    url: '/m2-not-req',
    headers: { 'x-forbidden-header': 'bypass' },
  })
  if (resNotReq.statusCode !== 400) {
    failures.push(`clause1_negated_required_header_bypass:status=${resNotReq.statusCode}`)
  }

  const res = await app.inject({
    method: 'GET',
    url: '/m2-req',
    headers: { 'x-api-key': 'valid-secret' },
  })
  if (res.statusCode !== 200) {
    failures.push(`clause2_positive_required_header_rejected_valid:status=${res.statusCode}`)
  }

  await app.close()
  return {
    caseId: 'M2',
    token: 'WITNESS_M2_REQUIRED_HEADER_LOWERCASE_MUTANT',
    src: 'third_party/fastify/lib/validation.js',
    failures,
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2)
  let targetCase = 'ALL'
  let fastifyRootArg: string | undefined
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--case' && i + 1 < args.length) {
      targetCase = args[++i]
    } else if (args[i] === '--fastify-root' && i + 1 < args.length) {
      fastifyRootArg = args[++i]
    }
  }

  verifyOriginLockRejectsOutsidePath(fastifyRootArg)
  const { fastify, rawBody } = loadLiveFastify(fastifyRootArg)

  const runners: Record<string, () => Promise<CaseResult>> = {
    H1: () => checkH1(fastify),
    H2: () => checkH2(fastify),
    H3: () => checkH3(rawBody),
    H4: () => checkH4(fastify),
    H5: () => checkH5(fastify),
    H6: () => checkH6(fastify),
    H7: () => checkH7(fastify),
    H8: () => checkH8(fastify),
    M1: () => checkM1(rawBody),
    M2: () => checkM2(fastify),
  }

  const casesToRun = targetCase === 'ALL' ? Object.keys(runners) : [targetCase]
  for (const cid of casesToRun) {
    if (!(cid in runners)) {
      console.error(`UNKNOWN_CASE:${cid}`)
      process.exit(2)
    }
  }

  let anyFailed = false
  for (const cid of casesToRun) {
    let res: CaseResult | null = null
    try {
      res = await runners[cid]()
    } catch (err) {
      const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err)
      console.error(`UNEXPECTED_WITNESS_RUNTIME_ERROR case=${cid} thrown:${msg}`)
      process.exit(2)
    }
    if (!res) {
      process.exit(2)
    }
    if (res.failures.length === 0) {
      console.log(`PASS_CLEAN_${res.caseId} src=${res.src}`)
    } else {
      anyFailed = true
      console.log(
        `${res.token} (${res.failures.length} clause(s) violated) src=${res.src} details=${res.failures.join(';')}`
      )
    }
  }

  process.exit(anyFailed ? 1 : 0)
}

main().catch((err) => {
  const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err)
  console.error(`UNEXPECTED_WITNESS_RUNTIME_ERROR top:${msg}`)
  process.exit(2)
})
