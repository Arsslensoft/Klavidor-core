// What the guard asks the npm registry. Shapes used:
//   GET /<name>  { time: { created, "<v>" }, versions: { "<v>": {
//                  _npmUser: { name, trustedPublisher? }, repository: { url }, scripts,
//                  gypfile, dist: { integrity, tarball, attestations: { provenance } } } } }
//   GET <dist.tarball>                    the package
//   GET /-/npm/v1/attestations/<name>@<v>  { attestations: [{ predicateType,
//                  bundle: { dsseEnvelope: { payload: base64 of an in-toto statement } } }] }
import { RegistryError } from './http.mjs'

const BASE = 'https://registry.npmjs.org'

const encode = (name) => name.replaceAll('/', '%2f')

/** "owner/repo" of a GitHub address, in lower case, or null. */
export function repositoryOf(address) {
  const match = /github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[@#/].*)?$/.exec(address ?? '')
  return match ? `${match[1]}/${match[2]}`.toLowerCase() : null
}

export function npmRegistry(http) {
  const cache = new Map()

  return {
    async package(name) {
      if (!cache.has(name)) {
        const document = await http.json(`${BASE}/${encode(name)}`)
        cache.set(name, document && summary(name, document))
      }
      return cache.get(name)
    },

    tarball: (url) => http.bytes(url),

    /** The repository a version's provenance names, or null when it names none. */
    async provenanceRepository(name, version) {
      const url = `${BASE}/-/npm/v1/attestations/${encode(name)}@${version}`
      const answer = await http.json(url)
      for (const attestation of answer?.attestations ?? []) {
        if (!attestation.predicateType?.startsWith('https://slsa.dev/provenance/')) continue
        const payload = attestation.bundle?.dsseEnvelope?.payload
        const predicate = JSON.parse(Buffer.from(payload, 'base64').toString('utf8')).predicate
        const address =
          predicate?.buildDefinition?.externalParameters?.workflow?.repository ??
          predicate?.invocation?.configSource?.uri
        return repositoryOf(address)
      }
      return null
    },
  }
}

function summary(name, document) {
  if (!document.time || !document.versions) {
    throw new RegistryError(`the npm registry gave no versions for ${name}`)
  }
  const versions = new Map()
  for (const [version, manifest] of Object.entries(document.versions)) {
    const scripts = manifest.scripts ?? {}
    versions.set(version, {
      published: document.time[version] ?? null,
      publisher: manifest._npmUser?.name ?? null,
      // Published by a workflow (trusted publishing), under one name for every package
      trusted: Boolean(manifest._npmUser?.trustedPublisher),
      repository: manifest.repository?.url ?? null,
      installScript: Boolean(
        scripts.preinstall || scripts.install || scripts.postinstall || manifest.gypfile,
      ),
      provenance: Boolean(manifest.dist?.attestations?.provenance),
      integrity: manifest.dist?.integrity ?? null,
      tarball: manifest.dist?.tarball ?? null,
    })
  }
  return { created: document.time.created ?? null, versions }
}
