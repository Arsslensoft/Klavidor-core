// What the guard asks crates.io. Who may publish a crate is cargo-vet's check, in CI. Shapes used:
//   GET /api/v1/crates/<name>/<v>  { version: { created_at, checksum, yanked } }
//   GET /api/v1/crates/<name>      { crate: { created_at } }
//   GET static.crates.io/crates/<name>/<name>-<v>.crate  the package
const API = 'https://crates.io/api/v1/crates'
const FILES = 'https://static.crates.io/crates'

export function cratesRegistry(http) {
  return {
    async version(name, version) {
      const answer = await http.json(`${API}/${name}/${encodeURIComponent(version)}`)
      if (!answer?.version) return null
      const { created_at: published, checksum, yanked } = answer.version
      return { published, checksum, yanked: Boolean(yanked) }
    },

    async created(name) {
      const answer = await http.json(`${API}/${name}`)
      return answer?.crate?.created_at ?? null
    },

    archive(name, version) {
      return http.bytes(`${FILES}/${name}/${name}-${encodeURIComponent(version)}.crate`)
    },
  }
}
