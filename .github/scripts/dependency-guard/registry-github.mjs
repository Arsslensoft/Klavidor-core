// What the guard asks GitHub's REST API: the pull request's files as data, and whether a commit an
// Action is pinned to is a released one. Shapes used:
//   GET compare/<a>...<b>        { status, merge_base_commit: { sha }, files: [{ filename, status }] }
//   GET contents/<path>?ref=<sha> (raw)
//   GET tags                     [{ name, commit: { sha } }]
//   GET releases/tags/<tag>      { published_at, updated_at, draft }
//   GET commits/<sha>            { commit: { committer: { date } } }
//   GET commits/<sha>/check-suites  { check_suites: [{ created_at }] }
//   GET repos/<o>/<r>            { default_branch }
//   GET/POST/PATCH issues comments  [{ id, body, created_at, updated_at, user: { login } }]
//   GET issues?creator=<login>&state=all  [{ number, title, user: { login }, pull_request? }]
//   POST issues { title, body }  { number }; PUT and DELETE issues/<n>/lock answer no content
import { RegistryError } from './http.mjs'

const API = 'https://api.github.com'
const PAGES = 20

export function githubRegistry(http, token) {
  const headers = (accept = 'application/vnd.github+json') => ({
    accept,
    'x-github-api-version': '2022-11-28',
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  })
  const get = (path) => http.json(`${API}/${path}`, { headers: headers() })

  async function pages(path, most = PAGES) {
    const all = []
    for (let page = 1; page <= most; page++) {
      const batch = await get(`${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`)
      if (!Array.isArray(batch)) throw new RegistryError(`GitHub gave no list for ${path}`)
      all.push(...batch)
      if (batch.length < 100) return all
    }
    throw new RegistryError(`GitHub's list at ${path} is longer than the guard reads`)
  }

  const send = (method, path, body) =>
    http.json(`${API}/${path}`, { method, headers: headers(), body: JSON.stringify(body) })

  return {
    async compare(repository, base, head) {
      const answer = await get(`repos/${repository}/compare/${base}...${head}`)
      if (!answer) throw new RegistryError(`GitHub could not compare ${base} and ${head}`)
      return answer
    },

    file(repository, path, ref) {
      const address = path.split('/').map(encodeURIComponent).join('/')
      return http.text(`${API}/repos/${repository}/contents/${address}?ref=${ref}`, {
        headers: headers('application/vnd.github.raw+json'),
      })
    },

    async tags(repository) {
      const tags = await pages(`repos/${repository}/tags`)
      return tags.map((tag) => ({ name: tag.name, sha: tag.commit.sha }))
    },

    /** When the release of a tag was published and last edited, on GitHub's clock, or null. */
    async release(repository, tag) {
      const release = await get(`repos/${repository}/releases/tags/${encodeURIComponent(tag)}`)
      if (!release?.published_at || release.draft) return null
      return { published: release.published_at, updated: release.updated_at ?? release.published_at }
    },

    async commitDate(repository, sha) {
      const commit = await get(`repos/${repository}/commits/${sha}`)
      return commit?.commit?.committer?.date ?? null
    },

    /** When GitHub first ran a check on the commit: its own clock, which an author cannot set. */
    async firstCheckDate(repository, sha) {
      const answer = await get(`repos/${repository}/commits/${sha}/check-suites?per_page=100`)
      const dates = (answer?.check_suites ?? []).map((suite) => suite.created_at).filter(Boolean)
      return dates.sort()[0] ?? null
    },

    /** Whether the commit is on the default branch or on a release branch of the tag. */
    async onBranch(repository, sha, tag) {
      const info = await get(`repos/${repository}`)
      const major = /^v?(\d+)/.exec(tag ?? '')?.[1]
      const branches = [info?.default_branch]
      if (major) {
        branches.push(`releases/v${major}`, `v${major}`, `release/v${major}`, `release/${tag}`)
      }
      for (const branch of branches.filter(Boolean)) {
        const answer = await get(`repos/${repository}/compare/${branch}...${sha}?per_page=1`)
        if (answer && ['behind', 'identical'].includes(answer.status)) return true
      }
      return false
    },

    // The notes of first sightings grow with the repository, so more pages of them are read
    comments: (repository, number) => pages(`repos/${repository}/issues/${number}/comments`, 100),
    issuesBy: (repository, login) =>
      pages(`repos/${repository}/issues?creator=${encodeURIComponent(login)}&state=all`),
    createIssue: (repository, title, body) =>
      send('POST', `repos/${repository}/issues`, { title, body }),
    lockIssue: (repository, number) =>
      http.text(`${API}/repos/${repository}/issues/${number}/lock`, {
        method: 'PUT',
        headers: headers(),
      }),
    unlockIssue: (repository, number) =>
      http.text(`${API}/repos/${repository}/issues/${number}/lock`, {
        method: 'DELETE',
        headers: headers(),
      }),
    createComment: (repository, number, body) =>
      send('POST', `repos/${repository}/issues/${number}/comments`, { body }),
    updateComment: (repository, id, body) =>
      send('PATCH', `repos/${repository}/issues/comments/${id}`, { body }),
  }
}
