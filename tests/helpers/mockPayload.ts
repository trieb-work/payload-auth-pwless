import type { PayloadRequest } from 'payload'

/**
 * A small in-memory Payload stand-in for unit tests.
 *
 * It implements just enough of the Local API (`find`, `findByID`, `create`,
 * `update`, `delete`, `count`), the raw adapter surface used by the plugin
 * (`payload.db.findOne`, `payload.db.updateOne`) and — when
 * `dbName: 'mongoose'` is used — the atomic `findOneAndUpdate` path of the
 * rate limiter. That makes the security-relevant behaviour (single-use
 * challenges, single-use magic link tokens, rate limit windows) testable
 * without a database, while the integration test in `tests/int` covers the
 * same flows against a real Payload + MongoDB.
 */

export interface MockDoc {
  [key: string]: unknown
  id: number | string
}

export interface MockWhere {
  [key: string]: unknown
}

export interface MockStore {
  [collection: string]: MockDoc[]
}

type PayloadResponse<T> = Promise<T>

export interface MockPayload {
  collections: Record<string, { config: Record<string, unknown> }>
  config: { cookiePrefix: string; routes?: Record<string, string> }
  count: (args: Record<string, unknown>) => PayloadResponse<{ totalDocs: number }>
  create: (args: Record<string, unknown>) => PayloadResponse<MockDoc>
  db: {
    connection: { db: { collection: (name: string) => MockMongoCollection } }
    findOne: (args: {
      collection: string
      req?: unknown
      where: MockWhere
    }) => Promise<MockDoc | null>
    name: string
    updateOne: (args: {
      collection: string
      data: Record<string, unknown>
      id?: number | string
      req?: unknown
      returning?: boolean
      where?: MockWhere
    }) => Promise<MockDoc | null>
  }
  delete: (args: Record<string, unknown>) => PayloadResponse<{ docs: MockDoc[] }>
  find: (args: Record<string, unknown>) => PayloadResponse<{ docs: MockDoc[]; totalDocs: number }>
  findByID: (args: Record<string, unknown>) => Promise<MockDoc>
  findGlobal: (args: Record<string, unknown>) => Promise<MockDoc>
  logger: {
    error: (...args: unknown[]) => void
    info: (...args: unknown[]) => void
    warn: (...args: unknown[]) => void
  }
  secret: string
  sendEmail: (args: Record<string, unknown>) => Promise<void>
  update: (args: Record<string, unknown>) => PayloadResponse<MockDoc>
}

export interface MockMongoCollection {
  findOneAndUpdate: (
    filter: Record<string, unknown>,
    update: Record<string, unknown>,
    options: Record<string, unknown>,
  ) => Promise<null | Record<string, unknown>>
}

export interface CreateMockPayloadArgs {
  /**
   * `mongoose` exercises the atomic MongoDB path of the rate limiter;
   * anything else exercises the adapter-independent fallback.
   * @default 'mongoose'
   */
  dbName?: string
  /**
   * Additional collections whose Local API calls are rejected with `Forbidden`
   * unless they pass `overrideAccess: true` explicitly. Payload's Local API
   * defaults to `true`, so this is deliberately stricter than the real default:
   * it pins that the plugin does not depend on the default. Use `['users']` to model
   * an app whose `users` access rules are restrictive.
   */
  lockedCollections?: string[]
  /**
   * Auth configuration returned as `users.auth` — the native session helper
   * reads `tokenExpiration`, `useSessions`, … from it.
   */
  usersAuth?: Record<string, unknown>
  usersSlug?: string
}

export function matchWhere(doc: MockDoc, where: MockWhere | undefined): boolean {
  if (!where) {
    return true
  }

  if (Array.isArray(where.and)) {
    return (where.and as MockWhere[]).every((condition) => matchWhere(doc, condition))
  }

  if (Array.isArray(where.or)) {
    return (where.or as MockWhere[]).some((condition) => matchWhere(doc, condition))
  }

  return Object.entries(where).every(([field, condition]) => {
    const value = readPath(doc, field)

    if (condition === null || typeof condition !== 'object') {
      return value === condition
    }

    const operators = condition as Record<string, unknown>

    if ('equals' in operators) {
      // A value that came out of an array traversal matches when any entry
      // equals the operand (Payload/Mongo dot-notation).
      if (Array.isArray(value)) {
        return value.some((entry) => entry === operators.equals)
      }

      return value === operators.equals
    }

    if ('exists' in operators) {
      return operators.exists ? value !== undefined : value === undefined
    }

    if ('greater_than' in operators) {
      return typeof value === 'string' && typeof operators.greater_than === 'string' ?
          value > operators.greater_than
        : false
    }

    if ('less_than' in operators) {
      return typeof value === 'string' && typeof operators.less_than === 'string' ?
          value < operators.less_than
        : false
    }

    return false
  })
}

export function readPath(doc: Record<string, unknown>, path: string): unknown {
  return path.split('.').reduce<unknown>((current, segment) => {
    if (current === null || typeof current !== 'object') {
      return undefined
    }

    // Dot-notation over an array field (MongoDB semantics): the next segment is
    // applied to every entry, e.g. `socialAccounts.provider`.
    if (Array.isArray(current)) {
      return current.map((entry) =>
        entry && typeof entry === 'object' ?
          (entry as Record<string, unknown>)[segment]
        : undefined,
      )
    }

    return (current as Record<string, unknown>)[segment]
  }, doc)
}

function writePath(target: Record<string, unknown>, path: string, value: unknown): void {
  const segments = path.split('.')
  let current = target

  for (const segment of segments.slice(0, -1)) {
    if (current[segment] === null || typeof current[segment] !== 'object') {
      current[segment] = {}
    }
    current = current[segment] as Record<string, unknown>
  }

  current[segments[segments.length - 1]] = value
}

export function createMockPayload(args: CreateMockPayloadArgs = {}): {
  payload: MockPayload
  store: MockStore
} {
  const { dbName = 'mongoose', lockedCollections = [], usersAuth, usersSlug = 'users' } = args

  // The plugin's internal collections deny every request-level access
  // (`() => false`); the plugin passes `overrideAccess: true` explicitly and the
  // mock enforces that (stricter than Payload's own default).
  const locked = new Set([
    'auth-rate-limits',
    'magic-link-tokens',
    'webauthn-challenges',
    ...lockedCollections,
  ])
  const assertAccess = (name: string, callArgs: Record<string, unknown>): void => {
    if (locked.has(name) && callArgs.overrideAccess !== true) {
      throw new Error(`Forbidden: access to "${name}" denied (overrideAccess missing)`)
    }
  }

  const store: MockStore = {
    'auth-rate-limits': [],
    'magic-link-tokens': [],
    [usersSlug]: [],
    'webauthn-challenges': [],
    'webauthn-credentials': [],
  }

  let idCounter = 0
  const nextId = (): string => {
    idCounter += 1
    return `id-${idCounter}`
  }

  const collection = (name: string): MockDoc[] => {
    store[name] ??= []
    return store[name]
  }

  const findDocs = (name: string, where: MockWhere | undefined): MockDoc[] =>
    collection(name).filter((doc) => matchWhere(doc, where))

  const applyData = (doc: MockDoc, data: Record<string, unknown>): MockDoc => {
    for (const [key, value] of Object.entries(data)) {
      writePath(doc as Record<string, unknown>, key, value)
    }
    return doc
  }

  const silentLogger = { error: () => {}, info: () => {}, warn: () => {} }

  // Set MOCK_PAYLOAD_DEBUG=1 to see what the handlers log while debugging a
  // failing test.
  /* eslint-disable no-console -- opt-in debug output driven by MOCK_PAYLOAD_DEBUG */
  const logger =
    process.env.MOCK_PAYLOAD_DEBUG ?
      {
        error: (...args: unknown[]) => console.error('[mock-payload]', ...args),
        info: (...args: unknown[]) => console.info('[mock-payload]', ...args),
        warn: (...args: unknown[]) => console.warn('[mock-payload]', ...args),
      }
    : silentLogger
  /* eslint-enable no-console */

  const payload: MockPayload = {
    collections: {
      [usersSlug]: {
        config: {
          slug: usersSlug,
          auth: {
            cookies: { sameSite: 'Lax', secure: false },
            maxLoginAttempts: 5,
            tokenExpiration: 7200,
            useSessions: true,
            ...(usersAuth ?? {}),
          },
          fields: [],
        },
      },
    },
    config: { cookiePrefix: 'payload', routes: { admin: '/admin' } },
    count: async (countArgs: Record<string, unknown>): Promise<{ totalDocs: number }> => {
      const name = String((countArgs as { collection: string }).collection)
      const where = (countArgs as { where?: MockWhere }).where
      assertAccess(name, countArgs)
      return { totalDocs: findDocs(name, where).length }
    },
    create: async (createArgs: Record<string, unknown>): Promise<MockDoc> => {
      const name = String((createArgs as { collection: string }).collection)
      const data = (createArgs as { data?: Record<string, unknown> }).data ?? {}
      assertAccess(name, createArgs)

      // Enforce unique constraints the plugin relies on.
      if (name === 'magic-link-tokens' && data.tokenHash) {
        const duplicate = collection(name).some((doc) => doc.tokenHash === data.tokenHash)
        if (duplicate) {
          throw new Error('Duplicate key: tokenHash')
        }
      }

      if (name === 'auth-rate-limits' && data.key) {
        const duplicate = collection(name).some((doc) => doc.key === data.key)
        if (duplicate) {
          throw new Error('Duplicate key: key')
        }
      }

      const doc: MockDoc = { id: nextId(), ...data }
      collection(name).push(doc)
      return doc
    },
    db: {
      name: dbName,
      connection: {
        db: {
          collection: (name: string): MockMongoCollection => ({
            findOneAndUpdate: async (
              filter: Record<string, unknown>,
              update: Record<string, unknown>,
              _options: Record<string, unknown>,
            ): Promise<null | Record<string, unknown>> => {
              const [existing] = findDocs(name, filter)
              const inc = (update.$inc ?? {}) as Record<string, number>
              const setOnInsert = (update.$setOnInsert ?? {}) as Record<string, unknown>

              if (!existing) {
                const doc: MockDoc = { id: nextId(), ...setOnInsert }
                for (const [key, amount] of Object.entries(inc)) {
                  doc[key] = amount
                }
                collection(name).push(doc)
                return doc as unknown as Record<string, unknown>
              }

              for (const [key, amount] of Object.entries(inc)) {
                existing[key] = Number(existing[key] ?? 0) + amount
              }

              return existing as unknown as Record<string, unknown>
            },
          }),
        },
      },
      findOne: async (findArgs: {
        collection: string
        where: MockWhere
      }): Promise<MockDoc | null> => findDocs(findArgs.collection, findArgs.where)[0] ?? null,
      updateOne: async (updateArgs: {
        collection: string
        data: Record<string, unknown>
        id?: number | string
        where?: MockWhere
      }): Promise<MockDoc | null> => {
        const docs = collection(updateArgs.collection)

        const index =
          updateArgs.id !== undefined ?
            docs.findIndex((doc) => String(doc.id) === String(updateArgs.id))
          : docs.findIndex((doc) => matchWhere(doc, updateArgs.where))

        if (index === -1) {
          return null
        }

        return applyData(docs[index], updateArgs.data)
      },
    },
    delete: async (deleteArgs: Record<string, unknown>): Promise<{ docs: MockDoc[] }> => {
      const name = String((deleteArgs as { collection: string }).collection)
      const id = (deleteArgs as { id?: number | string }).id
      const where = (deleteArgs as { where?: MockWhere }).where
      assertAccess(name, deleteArgs)
      const docs = collection(name)

      const removed = docs.filter((doc) =>
        id !== undefined ? String(doc.id) === String(id) : matchWhere(doc, where),
      )

      store[name] = docs.filter((doc) => !removed.includes(doc))

      return { docs: removed }
    },
    find: async (
      findArgs: Record<string, unknown>,
    ): Promise<{ docs: MockDoc[]; totalDocs: number }> => {
      const name = String((findArgs as { collection: string }).collection)
      const where = (findArgs as { where?: MockWhere }).where
      const limit = (findArgs as { limit?: number }).limit
      assertAccess(name, findArgs)
      const matched = findDocs(name, where)
      const docs = limit && limit > 0 ? matched.slice(0, limit) : matched
      return { docs, totalDocs: matched.length }
    },
    findByID: async (findArgs: Record<string, unknown>): Promise<MockDoc> => {
      const name = String((findArgs as { collection: string }).collection)
      const id = (findArgs as { id: number | string }).id
      assertAccess(name, findArgs)
      const doc = collection(name).find((entry) => String(entry.id) === String(id))

      if (!doc) {
        throw new Error(`Not found: ${name}/${String(id)}`)
      }

      return doc
    },
    findGlobal: async () => {
      throw new Error('findGlobal is not implemented in the mock payload')
    },
    logger,
    secret: 'hashed-payload-secret-for-unit-tests-000000',
    sendEmail: async () => {},
    update: async (updateArgs: Record<string, unknown>): Promise<MockDoc> => {
      const name = String((updateArgs as { collection: string }).collection)
      const id = (updateArgs as { id?: number | string }).id
      const where = (updateArgs as { where?: MockWhere }).where
      const data = (updateArgs as { data?: Record<string, unknown> }).data ?? {}
      assertAccess(name, updateArgs)

      const doc =
        id !== undefined ?
          collection(name).find((entry) => String(entry.id) === String(id))
        : findDocs(name, where)[0]

      if (!doc) {
        throw new Error(`Not found: ${name}`)
      }

      return applyData(doc, data)
    },
  } as unknown as MockPayload

  // The cast above hides a typo-guard: keep the shape honest at runtime.
  delete (payload as unknown as { findGlobal2?: unknown }).findGlobal2

  return { payload, store }
}

export interface MakeRequestArgs {
  body?: unknown
  headers?: Record<string, string>
  method?: string
  payload: unknown
  reqUser?: null | Record<string, unknown>
  routeParams?: Record<string, string>
  url?: string
}

/**
 * Builds a `PayloadRequest`-shaped object for endpoint handlers.
 */
export function makeRequest(args: MakeRequestArgs): PayloadRequest {
  const { body, headers = {}, payload, reqUser = null, routeParams, url } = args

  return {
    headers: new Headers({ host: 'localhost:3000', 'x-forwarded-for': '10.1.1.1', ...headers }),
    json: async () => body,
    payload,
    routeParams,
    url: url ?? 'http://localhost:3000/api/auth/test',
    user: reqUser,
  } as unknown as PayloadRequest
}

/**
 * Extracts a cookie value from a `Set-Cookie` header string.
 */
export function cookieValue(setCookie: string, name: string): null | string {
  const match = setCookie.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`))
  return match ? match[1] : null
}
