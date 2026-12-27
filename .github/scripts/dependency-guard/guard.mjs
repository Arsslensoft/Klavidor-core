// What the dependency guard does in each of its modes (../dependency-guard.mjs): reads the files,
// finds what a pull request changes, has each change judged (policy.mjs) and says what it found.
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'

import { readEdit } from './edits.mjs'
import { createHttp } from './http.mjs'
import {
  gradleSettings,
  lockfileKind,
  npmReleasePaths,
  parseLockfile,
} from './lockfiles.mjs'
import {
  actionAdvisories,
  advisories,
  isTool,
  judgeChange,
  OSV_ECOSYSTEM,
  swiftNames,
} from './policy.mjs'
import { cratesRegistry } from './registry-crates.mjs'
import { githubRegistry } from './registry-github.mjs'
import { imageRegistry } from './registry-images.mjs'
import { mavenRegistry } from './registry-maven.mjs'
import { npmRegistry } from './registry-npm.mjs'
import { osvRegistry } from './registry-osv.mjs'
import { pubRegistry } from './registry-pub.mjs'
import { compareVersions, ignoredAdvisories } from './versions.mjs'

export const PUBLISHERS = '.github/dependency-publishers.json'
const REPORT = '<!-- dependency-guard:report -->'
const SEEN = '<!-- dependency-guard:seen '
const BOT = 'github-actions[bot]'
const MARKS = 'Dependency guard: first sightings'
const MARKS_BODY =
  'The dependency guard (.github/scripts/dependency-guard.mjs) notes here when it first saw what ' +
  'no registry dates. Only its own unedited comments count: keep this issue, and delete a ' +
  'comment to start its counts again.'
const SKIPPED = new Set(['.git', 'node_modules', 'target', 'build', 'dist', '.dart_tool'])

export function registries(http, token) {
  return {
    npm: npmRegistry(http),
    pub: pubRegistry(http),
    crates: cratesRegistry(http),
    maven: mavenRegistry(http),
    github: githubRegistry(http, token),
    images: imageRegistry(http),
    osv: osvRegistry(http),
  }
}

function walk(root, folder = '') {
  const found = []
  for (const entry of readdirSync(join(root, folder), { withFileTypes: true })) {
    const path = folder ? `${folder}/${entry.name}` : entry.name
    if (entry.isDirectory()) {
      if (!SKIPPED.has(entry.name)) found.push(...walk(root, path))
    } else if (entry.isFile()) found.push(path)
  }
  return found
}

/** The lockfiles of a checkout and the Actions its workflows use. */
export function readTree(root) {
  const lockfiles = []
  const uses = []
  for (const path of walk(root)) {
    const kind = lockfileKind(path)
    if (kind) {
      const text = readFileSync(join(root, path), 'utf8')
      lockfiles.push({ path, kind, entries: parseLockfile(kind, text) })
    } else if (/^\.github\/.*\.ya?ml$/.test(path)) {
      const text = readFileSync(join(root, path), 'utf8')
      const pattern = /^\s*(?:- )?uses:\s*([\w.-]+\/[\w./-]+)@([\w.-]+)(?:[ \t]+#[ \t]*(\S+))?/gm
      for (const [, action, ref, comment] of text.matchAll(pattern)) {
        uses.push({ path, action, ref, tag: comment ?? (/^v\d/.test(ref) ? ref : null) })
      }
    }
  }
  return { lockfiles, uses }
}

// What makes two lockfile entries the same download
const identity = (e) =>
  [
    e.name,
    e.version,
    e.hash,
    e.resolved ?? '',
    e.source ?? '',
    e.description?.url ?? '',
    e.description?.['resolved-ref'] ?? '',
    e.file ?? '',
    e.path && e.installScript ? 'script' : '',
  ].join(' ')

function byName(entries) {
  const names = new Map()
  for (const entry of entries) {
    if (!names.has(entry.eco)) names.set(entry.eco, new Map())
    const versions = names.get(entry.eco)
    if (!versions.has(entry.name)) versions.set(entry.name, new Set())
    versions.get(entry.name).add(entry.version)
  }
  return names
}

/** The changes one lockfile of a pull request brings, against what the base branch already has. */
export function lockfileChanges(path, kind, before, headText, base) {
  const head = parseLockfile(kind, headText)
  const inBase = base.lockfiles.filter((l) => l.kind === kind).flatMap((l) => l.entries)
  const accepted = new Set([...before, ...inBase].map(identity))
  const old = byName([...before, ...inBase])
  const released = kind === 'npm' ? npmReleasePaths(headText, (name) => isTool('npm', name)) : null
  const changes = new Map()
  for (const entry of head) {
    if (entry.eco === 'maven') {
      // Only the checksums that are new for this file
      const unhashed = (e) => identity({ ...e, hash: '' })
      const known = [...before, ...inBase].filter((e) => unhashed(e) === unhashed(entry))
      const hashes = entry.hashes.filter((h) => !known.some((e) => e.hashes.includes(h)))
      if (known.length > 0 && hashes.length === 0 && !entry.other) continue
      const key = `${entry.name} ${entry.version}`
      const change = changes.get(key) ?? { ...entry, files: [], kind: 'release' }
      change.files.push({ name: entry.file, hashes, other: entry.other })
      changes.set(key, change)
      continue
    }
    if (accepted.has(identity(entry))) continue
    let use = 'release'
    if (released && !released.has(entry.path)) use = 'tool'
    if (entry.eco === 'pub' && entry.dependency === 'direct dev' && isTool('pub', entry.name)) {
      use = 'tool'
    }
    const key = identity(entry)
    const known = changes.get(key)
    if (known) {
      if (use === 'release') known.kind = 'release'
    } else changes.set(key, { ...entry, kind: use })
  }
  return [...changes.values()].map((change) => {
    const versions = [...(old.get(change.eco)?.get(change.name) ?? [])]
    const same = [...before, ...inBase].filter((e) => e.name === change.name)
    return {
      ...change,
      file: path,
      old: versions,
      added: versions.length === 0,
      oldSources: same.map((e) => e.source ?? ''),
      oldInstallScript: same.some((e) => e.installScript),
      oldLocation: same[0]?.location,
    }
  })
}

/**
 * The findings about a pull request's changed files. `files` are { path, status, before, after },
 * their contents as text; `base` is readTree() of the base branch.
 */
export async function guardFiles(ctx, files, base) {
  const findings = []
  const problem = (path, why) => findings.push({ kind: 'stop', subject: path, file: path, why })
  const changes = []
  const coordinates = []
  const heads = new Map()

  for (const file of files) {
    const { path, status, before, after } = file
    if (status !== 'modified') {
      problem(path, `the file is ${status}, which a version update does not do`)
      continue
    }
    try {
      const kind = lockfileKind(path)
      if (kind) {
        if (kind === 'gradle' && gradleSettings(before) !== gradleSettings(after)) {
          problem(path, 'changes how Gradle verifies dependencies, not only the checksums')
        }
        const old = parseLockfile(kind, before)
        heads.set(path, parseLockfile(kind, after))
        changes.push(...lockfileChanges(path, kind, old, after, base))
        continue
      }
      const edit = readEdit(path, before, after)
      for (const why of edit.problems) problem(path, why)
      for (const use of edit.actions) changes.push({ eco: 'actions', ...use })
      for (const pinned of edit.pins) changes.push({ eco: 'pin', ...pinned })
      for (const coordinate of edit.coordinates) coordinates.push({ ...coordinate, file: path })
      if (edit.distribution) {
        const { version, file: zip, sha256 } = edit.distribution
        changes.push({ eco: 'distribution', name: 'gradle', version, zip, sha256, file: path })
      }
    } catch (error) {
      problem(path, `could not be read: ${error.message}`)
    }
  }

  // A version a Gradle build file asks for has to be in the checksum file, where it is judged
  const gradle = base.lockfiles.filter((l) => l.kind === 'gradle')
  const pinned = gradle.flatMap((l) => heads.get(l.path) ?? l.entries)
  const names = byName(gradle.flatMap((l) => l.entries))
  for (const { group, artifact, version, file } of coordinates) {
    const name = `${group}:${artifact}`
    if (changes.some((c) => c.eco === 'maven' && c.name === name && c.version === version)) continue
    if (!pinned.some((e) => e.name === name && e.version === version)) {
      findings.push({
        kind: 'wait',
        subject: `${name}@${version}`,
        file,
        why: 'its checksums are not in verification-metadata.xml yet',
      })
      continue
    }
    const old = [...(names.get('maven')?.get(name) ?? [])]
    const change = { eco: 'maven', name, group, artifact, version, file, old }
    changes.push({ ...change, files: [], added: old.length === 0, kind: 'release' })
  }

  // The same change in two files is judged once, as what ships when either makes it so
  const unique = new Map()
  for (const change of changes) {
    const key = JSON.stringify([
      change.eco,
      change.name ?? change.action,
      change.version ?? change.ref,
      change.hash,
      change.files,
      change.oldRef,
      change.oldTag,
    ])
    if (!unique.has(key) || change.kind === 'release') unique.set(key, change)
  }
  for (const change of unique.values()) findings.push(...(await judgeChange(ctx, change)))
  return { findings, judged: unique.size }
}

// Each version a release is built from, by what OSV calls it, and whether it ships in the product.
// What only builds or tests it does not; of a Gradle dependency, only the highest version does,
// the older ones being what the verification file keeps.
function releaseQueries(lockfiles) {
  const queries = new Map()
  const add = (ecosystem, name, version, file, ships) => {
    if (!version) return
    const key = `${ecosystem} ${name} ${version}`
    const known = queries.get(key)
    queries.set(key, { ecosystem, name, version, file, ships: ships || known?.ships })
  }
  const highest = new Map()
  for (const { entries } of lockfiles) {
    for (const { eco, name, version } of entries) {
      if (eco !== 'maven') continue
      const known = highest.get(name)
      if (!known || compareVersions(version, known) > 0) highest.set(name, version)
    }
  }
  for (const { path, entries } of lockfiles) {
    for (const entry of entries) {
      const { eco, name, version } = entry
      if (eco === 'npm' && !entry.local) add('npm', name, version, path, !entry.dev)
      else if (eco === 'cargo' && entry.source) add('crates.io', name, version, path, true)
      else if (eco === 'maven') add('Maven', name, version, path, highest.get(name) === version)
      else if (eco === 'pub' && entry.source === 'hosted') {
        const tool = entry.dependency === 'direct dev' && isTool('pub', name)
        add(OSV_ECOSYSTEM.pub, name, version, path, !tool)
      } else if (eco === 'swift') {
        for (const swift of swiftNames(entry.location)) add('SwiftURL', swift, version, path, true)
      }
    }
  }
  return [...queries.values()]
}

/**
 * Everything a release is built from against OSV. A finding of the kind "stop" keeps it from being
 * built: a malware report on anything, or an advisory on what ships. One of the kind "warn" does
 * not: an advisory on what only builds or tests it.
 */
export async function checkRelease(ctx, tree) {
  const list = releaseQueries(tree.lockfiles)
  const answers = await ctx.registries.osv.query(list)
  const findings = []
  for (const [index, ids] of answers.entries()) {
    if (ids.length === 0) continue
    const { ecosystem, name, version, file, ships } = list[index]
    for (const { malware, reason } of await advisories(ctx, ecosystem, name, version)) {
      const kind = malware || ships ? 'stop' : 'warn'
      findings.push({ kind, subject: `${name}@${version}`, file, why: reason })
    }
  }
  const seen = new Set()
  for (const { action, tag, path } of tree.uses) {
    const key = `${action.split('/').slice(0, 2).join('/')}@${tag ?? 'no version'}`
    if (seen.has(key)) continue
    seen.add(key)
    for (const found of await actionAdvisories(ctx, action, tag?.replace(/^v/, ''))) {
      const why = tag ? found.reason : `${found.reason}, and no version comment says which this is`
      findings.push({ kind: found.malware ? 'stop' : 'warn', subject: key, file: path, why })
    }
  }
  return { findings, judged: list.length + seen.size }
}

// The keys a comment notes: only the bot's own, and only unedited, as an edited one could have
// gained a name after its date
function noted(comment) {
  if (comment.user?.login !== BOT || comment.updated_at !== comment.created_at) return []
  if (!comment.body?.startsWith(SEEN)) return []
  return JSON.parse(comment.body.slice(SEEN.length, comment.body.indexOf(' -->')))
}

/**
 * When the guard first saw what no registry dates, noted in one locked issue of the repository that
 * the bot opens: the notes outlive the pull request that brought them up.
 */
export function marks(github, repository) {
  let loaded
  const fresh = new Set()
  const load = () =>
    (loaded ??= (async () => {
      const issues = await github.issuesBy(repository, BOT)
      const [number] = issues
        .filter((i) => !i.pull_request && i.title === MARKS && i.user?.login === BOT)
        .map((i) => i.number)
        .sort((a, b) => a - b)
      const comments = number ? await github.comments(repository, number) : []
      const notes = comments.map((c) => ({ at: Date.parse(c.created_at), keys: noted(c) }))
      return { number, notes }
    })())

  // A locked issue takes comments from those who can write to the repository; should the
  // workflow's token not count as one, it unlocks the issue for the length of its own
  async function post(number, body) {
    try {
      await github.createComment(repository, number, body)
    } catch {
      await github.unlockIssue(repository, number)
      try {
        await github.createComment(repository, number, body)
      } finally {
        await github.lockIssue(repository, number)
      }
    }
  }

  return {
    async first(key) {
      const { notes } = await load()
      const dates = notes.filter((note) => note.keys.includes(key)).map((note) => note.at)
      if (dates.length === 0) fresh.add(key)
      return dates.length === 0 ? null : Math.min(...dates)
    },
    /** What followed `prefix` in the keys noted before. */
    async earlier(prefix) {
      const { notes } = await load()
      return notes
        .flatMap((note) => note.keys)
        .filter((key) => key.startsWith(prefix))
        .map((key) => key.slice(prefix.length))
    },
    async write() {
      if (fresh.size === 0) return
      let { number } = await load()
      if (!number) {
        number = (await github.createIssue(repository, MARKS, MARKS_BODY)).number
        await github.lockIssue(repository, number)
      }
      const keys = [...fresh]
      for (let start = 0; start < keys.length; start += 100) {
        const part = keys.slice(start, start + 100)
        // ">" escaped, so that no name can end the HTML comment that holds them
        const hidden = JSON.stringify(part).replaceAll('>', '\\u003e')
        const list = part.map((key) => `- ${code(key)}`).join('\n')
        await post(number, `${SEEN}${hidden} -->\nFirst seen:\n${list}`)
      }
      fresh.clear()
    },
  }
}

// The one comment on a pull request that says why it was not merged, kept up to date
async function comment(github, repository, number, text, passed) {
  const comments = await github.comments(repository, number)
  const old = comments.find((c) => c.user?.login === BOT && c.body?.startsWith(REPORT))
  if (old) await github.updateComment(repository, old.id, `${REPORT}\n${text}`)
  else if (!passed) await github.createComment(repository, number, `${REPORT}\n${text}`)
}

// Text from a pull request or a registry, shown as text: on one line, so that it cannot start a
// workflow command in the log, and with no mention, markup or link
const oneLine = (text) => String(text).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ')
const code = (text) => `\`${oneLine(text).replaceAll('`', "'")}\``
const plain = (text) =>
  oneLine(text)
    .replace(/[\\`*_[\]<>#|~]/g, '\\$&')
    .replaceAll('@', '@\u200b')
    .replaceAll('://', ':\u200b//')
    .replaceAll('www.', 'www\u200b.')

// A workflow command, its property and message escaped as the runner reads them
const escaped = (text) => oneLine(text).replaceAll('%', '%25')
const property = (text) => escaped(text).replaceAll(':', '%3A').replaceAll(',', '%2C')
const annotation = (level, key, value, message) =>
  `::${level} ${key}=${property(value)}::${escaped(message)}`

export function report(findings, judged) {
  if (findings.length === 0) return `The dependency guard passed (${judged} changes checked).`
  const lines = (kind) =>
    findings
      .filter((f) => f.kind === kind)
      .slice(0, 100)
      .map((f) => `- ${code(f.subject)} (${code(f.file)}): ${plain(f.why)}`)
  const parts = ['The dependency guard did not let this update merge by itself.']
  const [stop, wait] = [lines('stop'), lines('wait')]
  if (stop.length > 0) {
    parts.push(`**For you to look at.** Merge it yourself once you have, or close it.\n${stop.join('\n')}`)
  }
  if (wait.length > 0) {
    parts.push(`**Waiting.** The guard checks again every day.\n${wait.join('\n')}`)
  }
  return parts.join('\n\n')
}

/** Judges a pull request: 0 when it may merge by itself, 1 when it is held. */
export async function pullRequest(values, token, http = createHttp()) {
  const { repo, pr, head } = values
  const baseRef = values['base-ref']
  const baseDir = values['base-dir']
  if (!repo || !/^\d+$/.test(pr) || !/^[0-9a-f]{40}$/.test(head ?? '') || !baseRef || !baseDir) {
    throw new Error('--pr needs --repo, --head, --base-ref and --base-dir')
  }
  const all = registries(http, token)
  const sightings = marks(all.github, repo)
  const base = readTree(baseDir)
  const read = (path) => {
    const full = join(baseDir, path)
    return existsSync(full) ? readFileSync(full, 'utf8') : null
  }
  const ctx = {
    registries: all,
    now: Date.now(),
    ignores: ignoredAdvisories(read('osv-scanner.toml'), new Date()),
    publishers: JSON.parse(read(PUBLISHERS) ?? 'null'),
    existing: byName(base.lockfiles.flatMap((l) => l.entries)),
    seen: (key) => sightings.first(key),
    earlier: (prefix) => sightings.earlier(prefix),
  }

  const comparison = await all.github.compare(repo, baseRef, head)
  const from = comparison.merge_base_commit.sha
  const files = []
  for (const file of comparison.files ?? []) {
    const changed = { path: file.filename, status: file.status }
    if (file.status === 'modified') {
      changed.before = await all.github.file(repo, file.filename, from)
      changed.after = await all.github.file(repo, file.filename, head)
      if (changed.before === null || changed.after === null) changed.status = 'unreadable'
    }
    files.push(changed)
  }
  const result = await guardFiles(ctx, files, base)
  if (files.length === 0 || files.length >= 300) {
    const why = files.length === 0 ? 'changes no file' : 'changes more files than the guard reads'
    result.findings.push({ kind: 'stop', subject: `#${pr}`, file: baseRef, why })
  }
  const text = report(result.findings, result.judged)
  console.log(text)
  if (values.comment) {
    // A count that could not be noted starts again on the next run; the answer stands
    await sightings.write().catch((error) => {
      console.log(annotation('warning', 'title', 'Dependency guard', error.message))
    })
    await comment(all.github, repo, pr, text, result.findings.length === 0)
  }
  return result.findings.length === 0 ? 0 : 1
}

async function release(root) {
  const toml = join(root, 'osv-scanner.toml')
  const ctx = {
    registries: registries(createHttp()),
    ignores: ignoredAdvisories(existsSync(toml) ? readFileSync(toml, 'utf8') : null, new Date()),
  }
  const { findings, judged } = await checkRelease(ctx, readTree(root))
  const stops = findings.filter((f) => f.kind === 'stop').length
  for (const f of findings) {
    const level = f.kind === 'stop' ? 'error' : 'warning'
    console.log(annotation(level, 'file', f.file, `${f.subject}: ${f.why}`))
  }
  console.log(`${judged} packages checked, ${stops} reasons not to build a release.`)
  return stops === 0 ? 0 : 1
}

/** Writes who publishes each pub package the lockfiles here hold. */
export async function recordPublishers(root, pub) {
  const names = new Set()
  for (const { entries } of readTree(root).lockfiles) {
    for (const entry of entries) {
      if (entry.eco === 'pub' && entry.source === 'hosted') names.add(entry.name)
    }
  }
  const publishers = {}
  for (const name of [...names].sort()) publishers[name] = await pub.publisher(name)
  writeFileSync(join(root, PUBLISHERS), `${JSON.stringify(publishers, null, 2)}\n`)
  return names.size
}

async function main(argv) {
  const { values } = parseArgs({
    args: argv,
    options: {
      pr: { type: 'string' },
      repo: { type: 'string' },
      head: { type: 'string' },
      'base-ref': { type: 'string' },
      'base-dir': { type: 'string' },
      root: { type: 'string', default: '.' },
      comment: { type: 'boolean' },
      release: { type: 'boolean' },
      'record-publishers': { type: 'boolean' },
    },
  })
  if (values.release) return release(resolve(values.root))
  if (values['record-publishers']) {
    const count = await recordPublishers(resolve(values.root), pubRegistry(createHttp()))
    console.log(`Recorded ${count} publishers in ${PUBLISHERS}.`)
    return 0
  }
  if (values.pr) return pullRequest(values, process.env.GH_TOKEN ?? process.env.GITHUB_TOKEN)
  throw new Error('give --pr, --release or --record-publishers')
}

/** Runs the guard and leaves its exit status: 0 passed, 1 held, 2 failed. */
export async function run(argv) {
  try {
    process.exitCode = await main(argv)
  } catch (error) {
    console.log(annotation('error', 'title', 'Dependency guard', error.message))
    process.exitCode = 2
  }
}
