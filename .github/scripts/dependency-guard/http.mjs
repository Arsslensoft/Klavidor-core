// The one place the guard touches the network: requests with retries, a pause between calls to a
// registry that asks for one, and a size limit on downloads. A 404 is an answer (null); anything
// else that keeps failing is a RegistryError, which the guard reports as "could not be checked".
import { createHash } from 'node:crypto'

export class RegistryError extends Error {
  constructor(message, options) {
    super(message, options)
    this.name = 'RegistryError'
  }
}

// No second try makes a download smaller, so it is not reported as something to wait for
class TooLarge extends Error {}

const AGENT = 'klavidor-dependency-guard'
const MAX_BYTES = 200 * 1024 * 1024
const MAX_HASHED = 1024 * 1024 * 1024
// crates.io asks automated clients for at most one request a second
const PACE = { 'crates.io': 1100 }

const wait = (ms) => new Promise((done) => setTimeout(done, ms))

export function createHttp({ fetch = globalThis.fetch, sleep = wait, attempts = 4 } = {}) {
  const last = new Map()

  async function pace(host) {
    const gap = PACE[host]
    if (!gap) return
    const since = Date.now() - (last.get(host) ?? 0)
    if (since < gap) await sleep(gap - since)
    last.set(host, Date.now())
  }

  // The answer of `consume` for a successful response (or one `allow` names), null for a 404
  async function request(url, options, consume) {
    const { method = 'GET', headers = {}, body, allow = [] } = options
    const host = new URL(url).host
    let failure
    for (let attempt = 0; attempt < attempts; attempt++) {
      if (attempt > 0) await sleep(2000 * 2 ** (attempt - 1))
      await pace(host)
      try {
        const response = await fetch(url, {
          method,
          headers: { 'user-agent': AGENT, ...headers },
          body,
          signal: AbortSignal.timeout(300_000),
        })
        if (response.status === 404 || response.status === 410) return null
        if (response.ok || allow.includes(response.status)) return await consume(response)
        failure = new RegistryError(`${url} answered ${response.status}`)
        // 403 and 429 are how rate limits answer; other refusals do not change on a retry
        if (response.status < 500 && ![403, 408, 429].includes(response.status)) break
      } catch (error) {
        if (error instanceof TooLarge) throw error
        failure = new RegistryError(`${url} could not be read: ${error.message}`, { cause: error })
      }
    }
    throw failure
  }

  async function read(response, limit, each) {
    let size = 0
    for await (const chunk of response.body) {
      size += chunk.length
      if (size > limit) throw new TooLarge('the download is larger than the guard accepts')
      each(chunk)
    }
  }

  return {
    json: (url, options = {}) => request(url, options, (response) => response.json()),
    text: (url, options = {}) => request(url, options, (response) => response.text()),
    bytes: (url, options = {}) =>
      request(url, options, async (response) => {
        const chunks = []
        await read(response, MAX_BYTES, (chunk) => chunks.push(chunk))
        return Buffer.concat(chunks)
      }),
    /** The SHA-256 of a download and when the server says it was last changed. */
    digest: (url) =>
      request(url, {}, async (response) => {
        const hash = createHash('sha256')
        await read(response, MAX_HASHED, (chunk) => hash.update(chunk))
        return { sha256: hash.digest('hex'), lastModified: response.headers.get('last-modified') }
      }),
    /** The status and headers, those of a 401 (a registry asking for a token) among them. */
    headers: (url, options) =>
      request(url, { ...options, allow: [401] }, async (response) => ({
        status: response.status,
        headers: response.headers,
      })),
    head: (url) =>
      request(url, { method: 'HEAD' }, async (response) => ({
        lastModified: response.headers.get('last-modified'),
      })),
  }
}
