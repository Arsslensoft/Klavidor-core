// What the guard asks a container registry (the OCI distribution API): which image a tag names, and
// when it was pushed where the registry says so. Shapes used:
//   HEAD /v2/<repository>/manifests/<tag>  Docker-Content-Digest, or 401 with
//       WWW-Authenticate: Bearer realm="...",service="...",scope="..."
//   GET <realm>?service=...&scope=...      { token } or { access_token }
//   Docker Hub only:
//     GET hub.docker.com/v2/repositories/<repository>/tags/<tag>  { digest, tag_last_pushed }
//   gcr.io only:
//     GET gcr.io/v2/<repository>/tags/list  { manifest: { "<digest>": { timeUploadedMs } } }
import { RegistryError } from './http.mjs'

const HUB = 'registry-1.docker.io'
const MANIFESTS = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ')

/** Where an image name of a Dockerfile or a compose file points. */
export function imageAddress(name) {
  const [first, ...rest] = name.split('/')
  const hosted = rest.length > 0 && /[.:]|^localhost$/.test(first)
  if (hosted && first !== 'docker.io') return { host: first, repository: rest.join('/') }
  const path = hosted ? rest.join('/') : name
  return { host: HUB, repository: path.includes('/') ? path : `library/${path}` }
}

export function imageRegistry(http) {
  async function manifest(url, token) {
    const headers = { accept: MANIFESTS, ...(token ? { authorization: `Bearer ${token}` } : {}) }
    return http.headers(url, { method: 'HEAD', headers })
  }

  // An anonymous token, from where the registry's challenge says
  async function token(challenge) {
    const given = Object.fromEntries(
      [...String(challenge).matchAll(/(\w+)="([^"]*)"/g)].map((m) => [m[1], m[2]]),
    )
    if (!given.realm?.startsWith('https://')) throw new RegistryError('a registry asks for a login')
    const query = new URLSearchParams({ service: given.service ?? '', scope: given.scope ?? '' })
    const answer = await http.json(`${given.realm}?${query}`)
    const value = answer?.token ?? answer?.access_token
    if (!value) throw new RegistryError('a registry gave no token')
    return value
  }

  return {
    /** The digest the registry serves for a tag, or null when it has no such tag. */
    async digest(name, tag) {
      const { host, repository } = imageAddress(name)
      const url = `https://${host}/v2/${repository}/manifests/${tag}`
      let answer = await manifest(url)
      if (answer?.status === 401) {
        answer = await manifest(url, await token(answer.headers.get('www-authenticate')))
      }
      if (!answer) return null
      const digest = answer.headers.get('docker-content-digest')
      if (answer.status !== 200 || !digest) throw new RegistryError(`${host} gave no digest for ${name}`)
      return digest
    },

    /** When the registry says that digest was pushed under the tag, or null. */
    async pushed(name, tag, digest) {
      const { host, repository } = imageAddress(name)
      if (host === HUB) {
        const url = `https://hub.docker.com/v2/repositories/${repository}/tags/${tag}`
        const answer = await http.json(url)
        return answer?.digest === digest ? (answer.tag_last_pushed ?? null) : null
      }
      if (host === 'gcr.io') {
        const answer = await http.json(`https://gcr.io/v2/${repository}/tags/list`)
        const at = Number(answer?.manifest?.[digest]?.timeUploadedMs)
        return at > 0 ? new Date(at).toISOString() : null
      }
      return null
    },
  }
}
