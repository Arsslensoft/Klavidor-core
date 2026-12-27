// What the guard asks pub.dev. Shapes used:
//   GET /api/packages/<name>            { versions: [{ version, published, archive_sha256,
//                                         retracted, pubspec: { repository, homepage } }] }
//   GET /api/packages/<name>/publisher  { publisherId: "dart.dev" | null }
//   GET /api/archives/<name>-<v>.tar.gz the package
import { RegistryError } from './http.mjs'

const BASE = 'https://pub.dev'

export function pubRegistry(http) {
  const cache = new Map()

  return {
    async package(name) {
      if (!cache.has(name)) {
        const document = await http.json(`${BASE}/api/packages/${name}`)
        cache.set(name, document && summary(name, document))
      }
      return cache.get(name)
    },

    /** The verified publisher of a package, or null when an unverified uploader publishes it. */
    async publisher(name) {
      const answer = await http.json(`${BASE}/api/packages/${name}/publisher`)
      if (!answer || !('publisherId' in answer)) {
        throw new RegistryError(`pub.dev gave no publisher for ${name}`)
      }
      return answer.publisherId
    },

    archive(name, version) {
      return http.bytes(`${BASE}/api/archives/${name}-${encodeURIComponent(version)}.tar.gz`)
    },
  }
}

function summary(name, document) {
  if (!Array.isArray(document.versions)) {
    throw new RegistryError(`pub.dev gave no versions for ${name}`)
  }
  const versions = new Map()
  for (const entry of document.versions) {
    versions.set(entry.version, {
      published: entry.published ?? null,
      sha256: entry.archive_sha256 ?? null,
      retracted: Boolean(entry.retracted),
      repository: entry.pubspec?.repository ?? entry.pubspec?.homepage ?? null,
    })
  }
  const dates = [...versions.values()].map((v) => v.published).filter(Boolean)
  return { created: dates.sort()[0] ?? null, versions }
}
