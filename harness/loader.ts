import fs from 'node:fs'
import { createRequire, Module } from 'node:module'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HARNESS_DIR = path.dirname(fileURLToPath(import.meta.url))
const HARNESS_NODE_MODULES = path.resolve(HARNESS_DIR, 'node_modules')
const PINNED_FASTIFY_VERSION = '5.12.10'

type NodeModuleInternals = typeof Module & {
  _initPaths?: () => void
  _resolveFilename?: (
    request: string,
    parent: NodeModule | null | undefined,
    isMain: boolean,
    options?: Record<string, unknown>
  ) => string
}

export interface FastifyInstanceLike {
  get: (url: string, optsOrHandler: unknown, handler?: unknown) => FastifyInstanceLike
  post: (url: string, optsOrHandler: unknown, handler?: unknown) => FastifyInstanceLike
  route: (opts: Record<string, unknown>) => FastifyInstanceLike
  addHook: (name: string, fn: (...args: unknown[]) => unknown) => FastifyInstanceLike
  addSchema: (schema: Record<string, unknown>) => FastifyInstanceLike
  getSchema: (id: string) => Record<string, unknown> | undefined
  ready: () => Promise<void>
  listen: (opts: { port: number; host: string }) => Promise<string>
  close: () => Promise<void>
  inject: (opts: Record<string, unknown>) => Promise<{
    statusCode: number
    body: string
    headers: Record<string, string | string[] | undefined>
  }>
  server: {
    address: () => { port: number; address: string } | string | null
  }
}

export type FastifyFactory = (opts?: Record<string, unknown>) => FastifyInstanceLike

export type RawBodyFn = (
  request: Record<string, unknown>,
  reply: Record<string, unknown>,
  options: { limit: number | null },
  parser: { asString: boolean; asBuffer: boolean; bodyLimit: number; fn: (req: unknown, body: unknown, done: (err: unknown, val?: unknown) => void) => void },
  done: (err: unknown, body?: unknown) => void
) => void

export interface LoadedFastify {
  fastify: FastifyFactory
  rawBody: RawBodyFn
  fastifyRoot: string
  fastifyVersion: string
  loadedFastifyFiles: string[]
}

function isInsideDir(parentDir: string, candidatePath: string): boolean {
  const rel = path.relative(parentDir, candidatePath)
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel)
}

export function resolveExpectedFastifyRoot(explicitDir?: string): {
  fastifyRoot: string
  fastifyVersion: string
} {
  const raw =
    explicitDir ??
    process.env.FASTIFY_EXPECTED_ROOT ??
    path.resolve(HARNESS_DIR, '..', 'third_party', 'fastify')
  const fastifyRoot = fs.realpathSync(path.resolve(raw))
  const entry = path.join(fastifyRoot, 'fastify.js')
  if (!fs.existsSync(entry)) {
    throw new Error(`ORIGIN_LOCK_ERROR: missing Fastify entrypoint at ${entry}`)
  }
  const pkgPath = path.join(fastifyRoot, 'package.json')
  if (!fs.existsSync(pkgPath)) {
    throw new Error(`ORIGIN_LOCK_ERROR: missing Fastify package.json at ${pkgPath}`)
  }
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as {
    name?: string
    version?: string
  }
  if (pkg.name !== 'fastify' || pkg.version !== PINNED_FASTIFY_VERSION) {
    throw new Error(
      `ORIGIN_LOCK_ERROR: expected fastify@${PINNED_FASTIFY_VERSION}, found ${String(pkg.name)}@${String(pkg.version)}`
    )
  }
  const thirdPartyNm = path.join(fastifyRoot, 'node_modules')
  if (fs.existsSync(thirdPartyNm)) {
    throw new Error('ORIGIN_LOCK_ERROR: forbidden node_modules detected in third_party/fastify')
  }
  const harnessPkg = JSON.parse(
    fs.readFileSync(path.join(HARNESS_DIR, 'package.json'), 'utf-8')
  ) as { dependencies?: Record<string, string>; devDependencies?: Record<string, string> }
  if (harnessPkg.dependencies?.fastify || harnessPkg.devDependencies?.fastify) {
    throw new Error('ORIGIN_LOCK_ERROR: fastify must never be installed in harness/package.json')
  }
  if (!fs.existsSync(HARNESS_NODE_MODULES)) {
    throw new Error(`ORIGIN_LOCK_ERROR: harness/node_modules missing at ${HARNESS_NODE_MODULES}`)
  }
  return { fastifyRoot, fastifyVersion: pkg.version }
}

function configureIsolatedNodePath(): void {
  const current = process.env.NODE_PATH ? process.env.NODE_PATH.split(path.delimiter) : []
  if (!current.includes(HARNESS_NODE_MODULES)) {
    process.env.NODE_PATH = [HARNESS_NODE_MODULES, ...current].filter(Boolean).join(path.delimiter)
  }
  const modInternals = Module as NodeModuleInternals
  if (typeof modInternals._initPaths === 'function') {
    modInternals._initPaths()
  }
}

export function loadLiveFastify(explicitRoot?: string): LoadedFastify {
  const { fastifyRoot, fastifyVersion } = resolveExpectedFastifyRoot(explicitRoot)
  configureIsolatedNodePath()

  const fastifyEntry = fs.realpathSync(path.join(fastifyRoot, 'fastify.js'))
  const req = createRequire(fastifyEntry)
  const modInternals = Module as NodeModuleInternals
  const origResolve = modInternals._resolveFilename
  const loadedSet = new Set<string>()

  if (typeof origResolve === 'function') {
    modInternals._resolveFilename = function (
      request: string,
      parent: NodeModule | null | undefined,
      isMain: boolean,
      options?: Record<string, unknown>
    ): string {
      const resolved = origResolve.call(this, request, parent, isMain, options)
      if (parent?.filename) {
        const parentReal = fs.existsSync(parent.filename)
          ? fs.realpathSync(parent.filename)
          : parent.filename
        if (isInsideDir(fastifyRoot, parentReal) && request.startsWith('.')) {
          const resolvedReal = fs.realpathSync(resolved)
          if (!isInsideDir(fastifyRoot, resolvedReal)) {
            throw new Error(
              `ORIGIN_LOCK_ERROR: relative import '${request}' from '${parentReal}' escaped '${fastifyRoot}'`
            )
          }
          if (resolvedReal.includes(`${path.sep}node_modules${path.sep}`)) {
            throw new Error(
              `ORIGIN_LOCK_ERROR: forbidden node_modules path for Fastify internal '${resolvedReal}'`
            )
          }
          loadedSet.add(resolvedReal)
        }
      }
      return resolved
    }
  }

  try {
    // Evict any cached files under fastifyRoot so fresh patches in TempDir are always loaded
    for (const cachedKey of Object.keys(req.cache)) {
      if (isInsideDir(fastifyRoot, cachedKey)) {
        delete req.cache[cachedKey]
      }
    }

    const fastifyMod = req(fastifyEntry) as FastifyFactory | { fastify?: FastifyFactory }
    const fastify = typeof fastifyMod === 'function' ? fastifyMod : fastifyMod.fastify
    if (typeof fastify !== 'function') {
      throw new Error('ORIGIN_LOCK_ERROR: fastify.js did not export a callable factory')
    }
    loadedSet.add(fastifyEntry)

    const ctpPath = fs.realpathSync(path.join(fastifyRoot, 'lib', 'content-type-parser.js'))
    const symPath = fs.realpathSync(path.join(fastifyRoot, 'lib', 'symbols.js'))
    if (!isInsideDir(fastifyRoot, ctpPath) || !isInsideDir(fastifyRoot, symPath)) {
      throw new Error('ORIGIN_LOCK_ERROR: content-type-parser.js or symbols.js escaped fastifyRoot')
    }
    const ctpMod = req(ctpPath) as Record<symbol, { rawBody?: RawBodyFn }>
    const syms = req(symPath) as { kTestInternals: symbol }
    const rawBody = ctpMod[syms.kTestInternals]?.rawBody
    if (typeof rawBody !== 'function') {
      throw new Error('ORIGIN_LOCK_ERROR: kTestInternals.rawBody missing from live Fastify')
    }
    loadedSet.add(ctpPath)
    loadedSet.add(symPath)

    for (const cachedKey of Object.keys(req.cache)) {
      if (cachedKey.includes(`${path.sep}node_modules${path.sep}fastify${path.sep}`)) {
        throw new Error(`ORIGIN_LOCK_ERROR: loaded Fastify from node_modules: ${cachedKey}`)
      }
      if (isInsideDir(fastifyRoot, cachedKey)) {
        loadedSet.add(fs.realpathSync(cachedKey))
      }
    }

    const requiredLibs = [
      'lib/reply.js',
      'lib/validation.js',
      'lib/schemas.js',
      'lib/route.js',
      'lib/hooks.js',
      'lib/content-type-parser.js',
      'lib/wrap-thenable.js',
      'lib/error-handler.js',
      'lib/discard-payload.js',
    ]
    for (const rel of requiredLibs) {
      const expected = fs.realpathSync(path.join(fastifyRoot, rel))
      if (!loadedSet.has(expected)) {
        throw new Error(`ORIGIN_LOCK_ERROR: expected live Fastify module not loaded: ${rel}`)
      }
    }

    return {
      fastify,
      rawBody,
      fastifyRoot,
      fastifyVersion,
      loadedFastifyFiles: [...loadedSet].sort(),
    }
  } finally {
    if (typeof origResolve === 'function') {
      modInternals._resolveFilename = origResolve
    }
  }
}

export function verifyOriginLockRejectsOutsidePath(explicitRoot?: string): void {
  const { fastifyRoot } = resolveExpectedFastifyRoot(explicitRoot)
  const outsidePath = path.resolve(fastifyRoot, '..', 'outside_probe.js')
  if (isInsideDir(fastifyRoot, outsidePath)) {
    throw new Error('ORIGIN_LOCK_SELF_TEST_FAILED: outside path classified inside fastifyRoot')
  }
  let caught = false
  try {
    resolveExpectedFastifyRoot(path.resolve(HARNESS_DIR))
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    if (msg.includes('ORIGIN_LOCK_ERROR')) {
      caught = true
    } else {
      throw err
    }
  }
  if (!caught) {
    throw new Error('ORIGIN_LOCK_SELF_TEST_FAILED: non-Fastify directory bypassed origin lock')
  }
}
