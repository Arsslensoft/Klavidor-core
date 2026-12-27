// The dependency guard: decides whether a dependency update may merge by itself, and whether what a
// release is built from holds a reported package. It has no dependencies, and it reads the pull
// request's files as data: nothing of them is checked out, installed or run.
//
//   node dependency-guard.mjs --pr N --repo o/r --head SHA --base-ref main --base-dir DIR [--comment]
//       the auto-merge workflow's check of a pull request, run from the base branch's copy
//   node .github/scripts/dependency-guard.mjs --release
//       every lockfile here against OSV's malware reports and advisories, before a release is built
//   node .github/scripts/dependency-guard.mjs --record-publishers
//       writes .github/dependency-publishers.json, which the check of a pub update compares with
//
// Exit status: 0 passed, 1 held, 2 the guard itself failed (which holds too). The API token, for a
// pull request only, is GH_TOKEN. The same files are in every Klavidor repository.
import { run } from './dependency-guard/guard.mjs'

// Until the guard has said otherwise, nothing has passed
process.exitCode = 2
await run(process.argv.slice(2))
