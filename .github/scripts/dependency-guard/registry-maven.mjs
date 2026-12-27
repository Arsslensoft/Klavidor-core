// What the guard asks the Maven repositories the Gradle build reads, in its order. No answer shape
// but the files themselves: their SHA-256 is worked out here, and the publication date is the
// server's Last-Modified of the .pom. A .module file maps a file name to its address:
//   { variants: [{ files: [{ name, url }] }] }
// Gradle's own distributions: GET services.gradle.org/distributions/<file>.sha256, one hex line.
const GOOGLE = 'https://dl.google.com/dl/android/maven2'
const CENTRAL = 'https://repo.maven.apache.org/maven2'
const PLUGINS = 'https://plugins.gradle.org/m2'
const FLUTTER = 'https://storage.googleapis.com/download.flutter.io'
const DISTRIBUTIONS = 'https://services.gradle.org/distributions'

export function mavenRegistry(http) {
  const repositories = (group) => (group === 'io.flutter' ? [FLUTTER] : [GOOGLE, CENTRAL, PLUGINS])
  const folder = (base, group, artifact, version) =>
    `${base}/${group.replaceAll('.', '/')}/${artifact}/${version}`

  return {
    /** When the version was published, as the first repository that has it says, or null. */
    async published(group, artifact, version) {
      for (const base of repositories(group)) {
        const pom = `${folder(base, group, artifact, version)}/${artifact}-${version}.pom`
        const answer = await http.head(pom)
        if (answer) return { found: true, published: answer.lastModified }
      }
      return { found: false, published: null }
    },

    /** The SHA-256 of one file of a version, from the first repository that has it, or null. */
    async sha256(group, artifact, version, file) {
      for (const base of repositories(group)) {
        const at = folder(base, group, artifact, version)
        const direct = await http.digest(`${at}/${file}`)
        if (direct) return direct.sha256
        // Gradle may name a file otherwise than its address does (Kotlin multiplatform)
        const module = await http.json(`${at}/${artifact}-${version}.module`)
        for (const variant of module?.variants ?? []) {
          const entry = variant.files?.find((f) => f.name === file)
          if (!entry || !/^[\w.+-]+$/.test(entry.url)) continue
          const mapped = await http.digest(`${at}/${entry.url}`)
          if (mapped) return mapped.sha256
        }
      }
      return null
    },

    async distributionSha256(file) {
      const answer = await http.text(`${DISTRIBUTIONS}/${file}.sha256`)
      return answer?.trim() ?? null
    },
  }
}
