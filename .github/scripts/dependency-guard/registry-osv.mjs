// What the guard asks api.osv.dev. Shapes used:
//   POST /v1/querybatch  { queries: [{ package: { ecosystem, name }, version?, page_token? }] }
//     answers { results: [{ vulns: [{ id }], next_page_token? }] } in the queries' order
//   GET /v1/vulns/<id>   { id, aliases, withdrawn?, affected: [{ package: { ecosystem, name },
//     versions, ranges: [{ type, events: [{ introduced|fixed|last_affected }] }],
//     database_specific: { informational? } }] }
import { RegistryError } from './http.mjs'

const API = 'https://api.osv.dev/v1'

export function osvRegistry(http) {
  const details = new Map()

  async function batch(queries) {
    const answer = await http.json(`${API}/querybatch`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries }),
    })
    if (answer?.results?.length !== queries.length) {
      throw new RegistryError('OSV did not answer every question')
    }
    return answer.results
  }

  return {
    /** For each { ecosystem, name, version? }, the ids of the advisories that name it. */
    async query(packages) {
      const ids = packages.map(() => [])
      let open = packages.map((p, index) => ({ index, p, token: undefined }))
      for (let round = 0; open.length > 0; round++) {
        if (round > 20) throw new RegistryError('OSV keeps answering with more pages')
        const next = []
        for (let start = 0; start < open.length; start += 500) {
          const part = open.slice(start, start + 500)
          const results = await batch(
            part.map(({ p, token }) => ({
              package: { ecosystem: p.ecosystem, name: p.name },
              ...(p.version ? { version: p.version } : {}),
              ...(token ? { page_token: token } : {}),
            })),
          )
          results.forEach((result, i) => {
            ids[part[i].index].push(...(result.vulns ?? []).map((v) => v.id))
            if (result.next_page_token) next.push({ ...part[i], token: result.next_page_token })
          })
        }
        open = next
      }
      return ids
    },

    async advisory(id) {
      if (!details.has(id)) {
        const answer = await http.json(`${API}/vulns/${encodeURIComponent(id)}`)
        if (!answer?.id) throw new RegistryError(`OSV gave no advisory ${id}`)
        details.set(id, answer)
      }
      return details.get(id)
    },
  }
}
