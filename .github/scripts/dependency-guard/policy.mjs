// The rules one added or changed package has to pass before it may merge by itself. Every rule
// that does not hold is a finding: "wait" for what time or a second try settles, "stop" for what a
// person has to look at. What can't be checked is a finding too.
import { createHash } from 'node:crypto'

import { tarEntries } from './archive.mjs'
import { RegistryError } from './http.mjs'
import { repositoryOf } from './registry-npm.mjs'
import { compareVersions, oneEditApart } from './versions.mjs'

export const DAYS = { release: 14, tool: 7, security: 3, brandNew: 30 }

// What only tests and lints run. Everything else ships or builds what ships.
const TOOLS = {
  npm: [
    /^eslint(-|$)/,
    /^@eslint\//,
    /^@typescript-eslint\//,
    /^typescript-eslint$/,
    /^prettier(-|$)/,
    /^vitest$/,
    /^@vitest\//,
    /^@?playwright(\/|-|$)/,
    /^axe-core$/,
    /^@axe-core\//,
    /^@testing-library\//,
    /^(jsdom|happy-dom|fast-check|globals)$/,
  ],
  pub: [/^(test|flutter_test|flutter_driver|integration_test|lints|flutter_lints)$/, /^(mocktail|mockito|fake_async)$/],
}

export const isTool = (eco, name) => (TOOLS[eco] ?? []).some((pattern) => pattern.test(name))

export const OSV_ECOSYSTEM = { npm: 'npm', pub: 'Pub', cargo: 'crates.io', maven: 'Maven' }

const DAY = 24 * 60 * 60 * 1000
const CRATES_IO = /^(registry\+https:\/\/github\.com\/rust-lang\/crates\.io-index|sparse\+https:\/\/index\.crates\.io\/)$/
const SHA = /^[0-9a-f]{40}$/
// The SLSA generator has to be used by tag (its own documentation)
const BY_TAG = /^slsa-framework\/slsa-github-generator\//

// Names go into registry addresses: anything outside what the registries allow is refused
const NAMES = {
  npm: /^(@[a-z0-9~-][\w.~-]*\/)?[a-zA-Z0-9~-][\w.~-]*$/,
  pub: /^[a-z_][a-z0-9_]*$/,
  cargo: /^[A-Za-z][\w-]*$/,
  maven: /^[\w-][\w.-]*:[\w-][\w.-]*$/,
}
const VERSION = /^\d[\w.+-]*$/

const sorted = (versions) => [...versions].sort(compareVersions)

/** The version in use that a new one replaces: the highest below it, or else the highest. */
export function previousVersion(versions, version) {
  const all = sorted(versions)
  return all.filter((v) => compareVersions(v, version) <= 0).at(-1) ?? all.at(-1)
}

class Judgement {
  constructor(ctx, subject, file) {
    this.ctx = ctx
    this.subject = subject
    this.file = file
    this.findings = []
  }

  stop(why) {
    this.findings.push({ kind: 'stop', subject: this.subject, file: this.file, why })
  }

  wait(why) {
    this.findings.push({ kind: 'wait', subject: this.subject, file: this.file, why })
  }

  age(published, days) {
    const at = Date.parse(published ?? '')
    if (Number.isNaN(at)) return this.stop('the registry gives no publication date')
    const old = Math.floor((this.ctx.now - at) / DAY)
    if (old < days) this.wait(`published ${old} days ago; it merges by itself after ${days}`)
  }

  /** For what no registry dates: counted from the day the guard first saw it on this repository. */
  async seen(key, days, why = 'no publication date to go by') {
    const first = await this.ctx.seen(key)
    const old = first ? Math.floor((this.ctx.now - first) / DAY) : 0
    if (old < days) {
      this.wait(`${why}; first seen ${old} days ago, it merges after ${days}`)
    }
  }

  lookAlike(name, names) {
    // A scope that is in use belongs to people already trusted with a name in it
    const scope = /^@[^/]+\//.exec(name)?.[0]
    if (scope && [...names].some((known) => known.startsWith(scope))) return
    const other = [...names].find((known) => oneEditApart(name, known))
    if (other) this.stop(`new here, and one letter from ${other}, which is used already`)
  }

  brandNew(created) {
    const at = Date.parse(created ?? '')
    if (Number.isNaN(at)) return this.stop('the registry does not say when the package first appeared')
    if (this.ctx.now - at < DAYS.brandNew * DAY) {
      this.wait(`a new package, first published less than ${DAYS.brandNew} days ago`)
    }
  }
}

// Malware by its own id, or by an alias of it
async function isMalware(ctx, id) {
  if (id.startsWith('MAL-')) return true
  const { aliases = [] } = await ctx.registries.osv.advisory(id)
  return aliases.some((alias) => alias.startsWith('MAL-'))
}

// Whether the repository has set this advisory aside, or it is no vulnerability at all
async function setAside(ctx, id, ecosystem, name, version) {
  if (await isMalware(ctx, id)) return false
  if (ctx.ignores.ids.has(id) || ctx.ignores.packages.has(`${ecosystem} ${name} ${version}`)) {
    return true
  }
  const advisory = await ctx.registries.osv.advisory(id)
  const aliases = advisory.aliases ?? []
  const notes = (advisory.affected ?? []).map((a) => a.database_specific?.informational)
  return (
    Boolean(advisory.withdrawn) ||
    (notes.length > 0 && notes.every((n) => n === 'unmaintained' || n === 'notice')) ||
    aliases.some((alias) => ctx.ignores.ids.has(alias))
  )
}

/**
 * What the advisories say against one version of a package: [{ malware, reason }]. `before` is the
 * version in use: an advisory it has already, unless a malware report, is no reason against.
 */
export async function advisories(ctx, ecosystem, name, version, { added = false, before } = {}) {
  const queries = [{ ecosystem, name, version }]
  if (added) queries.push({ ecosystem, name })
  else if (before) queries.push({ ecosystem, name, version: before })
  const [own, other = []] = await ctx.registries.osv.query(queries)
  const found = []
  for (const id of own) {
    if (await setAside(ctx, id, ecosystem, name, version)) continue
    const malware = await isMalware(ctx, id)
    if (!malware && !added && other.includes(id)) continue
    found.push({ malware, reason: malware ? `reported as malware (${id})` : `has the advisory ${id}` })
  }
  for (const id of added ? other : []) {
    if (id.startsWith('MAL-') && !own.includes(id)) {
      const reason = `new here, and the package has been reported as malware before (${id})`
      found.push({ malware: true, reason })
    }
  }
  return found
}

const sameName = (a, b) => a?.toLowerCase() === b?.toLowerCase()

const fixedIn = (advisory, ecosystem, name, version) =>
  (advisory.affected ?? []).some(
    (affected) =>
      affected.package?.ecosystem === ecosystem &&
      sameName(affected.package.name, name) &&
      (affected.ranges ?? []).some((range) =>
        (range.events ?? []).some((e) => e.fixed && compareVersions(e.fixed, version) === 0),
      ),
  )

/** Whether a GitHub advisory against a version in use names the new one as its fix. */
export async function securityFix(ctx, ecosystem, name, old, version) {
  if (old.length === 0) return false
  const answers = await ctx.registries.osv.query(
    old.map((v) => ({ ecosystem, name, version: v })),
  )
  for (const id of new Set(answers.flat())) {
    if (!id.startsWith('GHSA-')) continue
    if (fixedIn(await ctx.registries.osv.advisory(id), ecosystem, name, version)) return true
  }
  return false
}

const major = (version) => Number(/^v?(\d+)/.exec(String(version))?.[1] ?? 0)

// GitHub's "last known affected" bound, as "< 3.0.0" or ">= 1.0, <= 2.4": whether the version is
// within it. Without one, or in another form, nothing is ruled out.
function lastKnown(bound, version) {
  const parts = String(bound ?? '')
    .split(',')
    .map((part) => /^\s*(<=|>=|<|>|=)\s*v?(\d[\w.+-]*)\s*$/.exec(part))
  if (parts.includes(null)) return true
  return parts.every(([, operator, limit]) => {
    const order = compareVersions(version, limit)
    if (operator === '=') return order === 0
    return operator.startsWith('<')
      ? order < 0 || (operator === '<=' && order === 0)
      : order > 0 || (operator === '>=' && order === 0)
  })
}

// Whether a version lies in one of an advisory's ranges; OSV does not order Actions' versions
function inRange(advisory, names, version) {
  const entries = (advisory.affected ?? []).filter(
    (affected) =>
      affected.package?.ecosystem === 'GitHub Actions' &&
      names.some((name) => sameName(affected.package.name, name)),
  )
  // The majors that have a range with an end of their own
  const ended = entries
    .flatMap((affected) => affected.ranges ?? [])
    .filter((range) => range.events?.some((e) => e.fixed || e.last_affected))
    .flatMap((range) => range.events.filter((e) => e.introduced !== undefined))
    .map((e) => major(e.introduced))
  return entries.some((affected) => {
    if (affected.versions?.some((v) => compareVersions(v, version) === 0)) return true
    return (affected.ranges ?? []).some((range) => {
      let inside = false
      let openFrom = null
      for (const event of range.events ?? []) {
        if (event.introduced !== undefined) {
          openFrom = event.introduced
          if (event.introduced === '0' || compareVersions(version, event.introduced) >= 0) {
            inside = true
          }
          continue
        }
        openFrom = null
        if (event.fixed && compareVersions(version, event.fixed) >= 0) inside = false
        else if (event.last_affected && compareVersions(version, event.last_affected) > 0) {
          inside = false
        }
      }
      if (!inside || openFrom === null) return inside
      // A range without an end stops at the last version known to be affected, and before a later
      // major that has a range of its own
      const bound = affected.database_specific?.last_known_affected_version_range
      const later = ended.filter((m) => m > major(openFrom))
      return lastKnown(bound, version) && !later.some((m) => major(version) >= m)
    })
  })
}

/** The advisories and the malware reports against one version of an Action, or against any. */
export async function actionAdvisories(ctx, action, version) {
  const repository = action.split('/').slice(0, 2).join('/')
  const [ids] = await ctx.registries.osv.query([{ ecosystem: 'GitHub Actions', name: repository }])
  const found = []
  for (const id of ids) {
    const advisory = await ctx.registries.osv.advisory(id)
    if (version !== undefined && !inRange(advisory, [repository, action], version)) continue
    const malware = await isMalware(ctx, id)
    if (malware || !ctx.ignores.ids.has(id)) {
      found.push({ id, malware, advisory, reason: malware ? `reported as malware (${id})` : `has the advisory ${id}` })
    }
  }
  return found
}

// The version in use that a change replaces, when it replaces one
const replaced = (change) =>
  change.old?.length ? previousVersion(change.old, change.version) : undefined

const inUse = (change) => ({ added: change.added, before: replaced(change) })

// What every registry package shares: advisories, age (with the three days of a security fix)
async function common(judge, change, published) {
  const { ctx } = judge
  const ecosystem = OSV_ECOSYSTEM[change.eco]
  const found = await advisories(ctx, ecosystem, change.name, change.version, inUse(change))
  for (const { reason } of found) judge.stop(reason)
  const old = change.old.filter((v) => v !== change.version)
  const fix = await securityFix(ctx, ecosystem, change.name, old, change.version)
  judge.age(published, fix ? DAYS.security : DAYS[change.kind])
}

function newPackage(judge, change, created) {
  if (!change.added) return
  judge.brandNew(created)
  judge.lookAlike(change.name, judge.ctx.existing.get(change.eco)?.keys() ?? [])
}

const digestOf = (bytes, algorithm, form) => createHash(algorithm).update(bytes).digest(form)

// What an npm package runs when it is installed, read from the package itself: npm goes by the
// files it unpacked, whatever the registry's document says of them
async function installHooks(registry, url, integrity) {
  if (!url?.startsWith('https://registry.npmjs.org/')) throw new Error('no tarball to read')
  const bytes = await registry.tarball(url)
  const matches = String(integrity)
    .split(/\s+/)
    .some((part) => {
      const [, algorithm, value] = /^(sha1|sha256|sha384|sha512)-(.+)$/.exec(part) ?? []
      return algorithm && bytes && digestOf(bytes, algorithm, 'base64') === value
    })
  if (!matches) throw new Error('the tarball does not match its checksum')

  // npm drops the first folder of every path, whatever it is called
  const files = new Map()
  for (const [name, read] of tarEntries(bytes)) {
    const path = name.slice(name.indexOf('/') + 1)
    if (path !== 'package.json' && path !== 'binding.gyp') continue
    if (files.has(path)) throw new Error(`the tarball holds two files named ${path}`)
    files.set(path, read())
  }
  const { scripts } = JSON.parse(files.get('package.json'))
  const hooks = new Set()
  for (const script of ['preinstall', 'install', 'postinstall']) {
    if (scripts?.[script]) hooks.add(`${script}: ${scripts[script]}`)
  }
  // npm builds what holds a binding.gyp, with or without a script that says so
  if (files.has('binding.gyp')) {
    hooks.add(`binding.gyp ${digestOf(files.get('binding.gyp'), 'sha256', 'hex').slice(0, 16)}`)
  }
  return hooks
}

// A script on installation that no version in use has
async function npmScripts(judge, change, info, published) {
  const { npm } = judge.ctx.registries
  const inUse = change.old.map((v) => info.versions.get(v)).filter(Boolean)
  const hooks = await installHooks(npm, change.resolved, change.hash)
  const had = new Set()
  if (hooks.size > 0) {
    for (const v of inUse) {
      for (const hook of await installHooks(npm, v.tarball, v.integrity)) had.add(hook)
    }
  }
  const fresh = [...hooks].filter((hook) => !had.has(hook))
  const claimed = published.installScript || change.installScript
  const before = inUse.some((v) => v.installScript) || change.oldInstallScript
  if (fresh.length > 0) {
    const what = fresh.map((hook) => hook.slice(0, 120)).join('; ')
    judge.stop(`runs a script on installation that what is in use does not (${what})`)
  } else if (claimed && !before) {
    judge.stop('runs a script on installation, which what is in use does not')
  }
}

// The GitHub repository the version in use comes from: what its provenance names, or an earlier
// version's when it has none, or else what it declares itself
async function repositoryInUse(registry, name, info, previous) {
  const until = Date.parse(info.versions.get(previous).published)
  const proven = [...info.versions]
    .filter(([v, entry]) => entry.provenance && (v === previous || Date.parse(entry.published) <= until))
    .sort(([a, x], [b, y]) => (a === previous) - (b === previous) || Date.parse(x.published) - Date.parse(y.published))
    .at(-1)
  if (proven) return registry.provenanceRepository(name, proven[0])
  return repositoryOf(info.versions.get(previous).repository)
}

// Published by someone who published a version in use, or published it in the year before that one.
// A new name, and a workflow (whose name says nothing of who ran it), are taken only on provenance
// from the repository of the version in use.
async function npmPublisher(judge, change, info, published, previous) {
  const { npm } = judge.ctx.registries
  const until = Date.parse(info.versions.get(previous).published)
  const known = new Set()
  for (const [version, v] of info.versions) {
    const at = Date.parse(v.published)
    const recent = at <= until && at >= until - 365 * DAY
    if (!v.trusted && (recent || change.old.includes(version))) known.add(v.publisher)
  }
  if (!published.trusted && published.publisher && known.has(published.publisher)) return

  const who = published.trusted ? 'a workflow' : (published.publisher ?? 'no named account')
  if (!published.provenance) {
    const which = published.trusted ? 'without provenance to say which' : 'not the publisher of the version in use'
    return judge.stop(`published by ${who}, ${which}`)
  }
  const is = await npm.provenanceRepository(change.name, change.version)
  const was = await repositoryInUse(npm, change.name, info, previous)
  if (!is || is !== was) {
    judge.stop(
      `published by ${who} from ${is ?? 'an unnamed repository'}, ` +
        `not from ${was ?? 'a repository the version in use names'}`,
    )
  }
}

async function npm(judge, change) {
  const { registries } = judge.ctx
  if (change.local || change.bundled) {
    return judge.stop('not a package from the registry of its own, so it cannot be checked')
  }
  if (!change.resolved.startsWith(`https://registry.npmjs.org/${change.name}/-/`)) {
    return judge.stop('comes from somewhere other than the npm registry')
  }
  const info = await registries.npm.package(change.name)
  const published = info?.versions.get(change.version)
  if (!published) return judge.stop('this version is not on the npm registry')
  if (!change.hash || change.hash !== published.integrity) {
    judge.stop('the checksum in the lockfile is not the registry one')
  }
  await common(judge, change, published.published)
  newPackage(judge, change, info.created)

  await npmScripts(judge, change, info, published)
  if (change.added) return
  const before = previousVersion(change.old, change.version)
  const previous = info.versions.get(before)
  if (!previous) return judge.stop('the version in use is not on the registry to compare with')
  await npmPublisher(judge, change, info, published, before)
  if (previous.provenance) {
    if (!published.provenance) {
      judge.stop('no longer says which repository and build it comes from (provenance)')
    } else {
      const [was, is] = [
        await registries.npm.provenanceRepository(change.name, before),
        await registries.npm.provenanceRepository(change.name, change.version),
      ]
      if (!is || was !== is) judge.stop(`built from ${is ?? 'an unnamed repository'} and no longer from ${was}`)
    }
  }
}

// The files of a pub package that run at build time
function pubHooks(archive) {
  const hooks = new Set()
  for (const name of tarEntries(archive).keys()) {
    const kind = /^(hook\/(build|link)\.dart|build\.dart|android\/build\.gradle(\.kts)?)$/.test(name)
      ? name.replace(/\.kts$/, '')
      : /^(ios|darwin|macos)\/([\w-]+\.podspec|.*Package\.swift)$/.test(name)
        ? `${name.split('/')[0]} build script`
        : null
    if (kind) hooks.add(kind)
  }
  return hooks
}

const owner = (address) => repositoryOf(address)?.split('/')[0] ?? null

// Who publishes a package is what .github/dependency-publishers.json records. A package that is not
// in it yet has its publisher noted when the guard first sees it, and compared from then on.
async function pubPublisher(judge, change) {
  const { ctx } = judge
  const publisher = await ctx.registries.pub.publisher(change.name)
  if (publisher === null) {
    return judge.stop('has no verified publisher, so who publishes it cannot be checked')
  }
  const recorded = ctx.publishers?.[change.name]
  if (recorded !== undefined) {
    if (recorded !== publisher) {
      judge.stop(`its publisher is ${publisher}, and was ${recorded ?? 'unverified'}`)
    }
    return
  }
  const key = `pub-publisher ${change.name} `
  const other = (await ctx.earlier(key)).find((noted) => noted !== publisher)
  if (other) judge.stop(`its publisher is ${publisher}, and was ${other} when the guard first saw it`)
  await judge.seen(`${key}${publisher}`, DAYS[change.kind], 'its publisher is not recorded yet')
}

async function pub(judge, change) {
  const { registries } = judge.ctx
  // The repository's own folders, where that is what the package was before
  if (change.source === 'path') {
    if (!change.oldSources.includes('path')) judge.stop('now comes from a folder, which is not checked')
    return
  }
  // The Flutter SDK's own packages; one that came from pub.dev until now is not one
  if (change.source === 'sdk') {
    if (change.oldSources.some((source) => source !== 'sdk')) {
      judge.stop('now comes from the SDK, which is not checked')
    }
    return
  }
  if (change.source !== 'hosted' || change.description.url !== 'https://pub.dev') {
    return judge.stop('comes from somewhere other than pub.dev')
  }
  const info = await registries.pub.package(change.name)
  const published = info?.versions.get(change.version)
  if (!published) return judge.stop('this version is not on pub.dev')
  if (!change.hash || change.hash !== published.sha256) {
    judge.stop('the checksum in the lockfile is not the registry one')
  }
  if (published.retracted) judge.stop('this version has been retracted')
  await common(judge, change, published.published)
  newPackage(judge, change, info.created)

  const before = change.added ? null : previousVersion(change.old, change.version)
  const hooks = pubHooks(await registries.pub.archive(change.name, change.version))
  const had = before ? pubHooks(await registries.pub.archive(change.name, before)) : new Set()
  for (const hook of hooks) {
    if (!had.has(hook)) judge.stop(`brings a build hook that was not there before (${hook})`)
  }
  await pubPublisher(judge, change)
  if (change.added) return

  const [was, is] = [owner(info.versions.get(before)?.repository), owner(published.repository)]
  if (was && is && was !== is) judge.stop(`its repository moved from ${was} to ${is}`)
}

const SCRIPT = 'a build script'
const MACRO = 'a macro run by the compiler'
const unread = (key) => `a ${key} setting the guard does not understand`
const LIBRARIES = /^\[\s*((["'])(lib|rlib|dylib|cdylib|staticlib|bin)\2\s*,?\s*)*\]$/

// What one line of a Cargo.toml that sets one of these three asks the compiler to run
function crateSetting(key, value) {
  const name = key.replace('_', '-')
  if (name === 'crate-type') {
    if (/proc[-_]macro/.test(value)) return MACRO
    return LIBRARIES.test(value) ? null : unread(name)
  }
  if (/^false\b/.test(value)) return null
  const on = name === 'build' ? /^(true\b|["'])/ : /^true\b/
  if (on.test(value)) return name === 'build' ? SCRIPT : MACRO
  return unread(name)
}

// The build script and the macros of a crate, which run when it is compiled. The manifest is the
// publisher's to write, so every line that sets one is read, wherever it stands.
function crateHooks(archive, name, version) {
  const entries = tarEntries(archive)
  const manifest = entries.get(`${name}-${version}/Cargo.toml`)?.()
  if (manifest === undefined) throw new Error('the crate has no Cargo.toml')
  const hooks = new Set()
  if (entries.has(`${name}-${version}/build.rs`)) hooks.add(SCRIPT)
  // A key spelled with escapes could be any of them
  if (/"[^"\n]*\\[^"\n]*"\s*=/.test(manifest)) hooks.add(unread('quoted'))
  // Where TOML lets a key stand: at the start of a line, in an inline table or after a dot
  const lines =
    /(?:^[ \t]*|[{,.][ \t]*)["']?(build|proc[-_]macro|crate[-_]type)["']?[ \t]*=[ \t]*(\[[^\]]*\]|[^\n]*)/gm
  for (const [, key, raw] of manifest.matchAll(lines)) {
    const found = crateSetting(key, raw.replace(/#[^\n]*/g, '').trim())
    if (found) hooks.add(found)
  }
  return hooks
}

async function cargo(judge, change) {
  const { registries } = judge.ctx
  // A crate of this workspace, which one that came from a registry until now is not
  if (!change.source) {
    if (!change.oldSources.includes('')) judge.stop('has no source any more, so it is not checked')
    return
  }
  if (!CRATES_IO.test(change.source)) return judge.stop('comes from somewhere other than crates.io')
  const published = await registries.crates.version(change.name, change.version)
  if (!published) return judge.stop('this version is not on crates.io')
  if (!change.hash || change.hash !== published.checksum) {
    judge.stop('the checksum in the lockfile is not the registry one')
  }
  if (published.yanked) judge.stop('this version has been yanked')
  await common(judge, change, published.published)
  if (change.added) newPackage(judge, change, await registries.crates.created(change.name))

  const hooksOf = async (version) =>
    crateHooks(await registries.crates.archive(change.name, version), change.name, version)
  const hooks = await hooksOf(change.version)
  if (hooks.size === 0) return
  const had = change.added ? new Set() : await hooksOf(previousVersion(change.old, change.version))
  for (const hook of hooks) {
    if (!had.has(hook)) judge.stop(`brings ${hook} that was not there before`)
  }
}

/** One version of a Gradle dependency, with the artifacts whose checksums are new. */
async function maven(judge, change) {
  const { registries, existing } = judge.ctx
  const { group, artifact, version } = change
  for (const file of change.files) {
    if (file.other || file.hashes.length === 0) {
      judge.stop(`${file.name}: a checksum other than SHA-256, or none`)
      continue
    }
    if (!/^[\w.+-]+$/.test(file.name)) {
      judge.stop(`${file.name}: not a file name the guard can look up`)
      continue
    }
    const actual = await registries.maven.sha256(group, artifact, version, file.name)
    if (!actual) judge.stop(`${file.name} is not in the repositories the build reads`)
    else if (file.hashes.some((hash) => hash !== actual)) {
      judge.stop(`${file.name}: the pinned checksum is not the repository one`)
    }
  }
  const answer = await registries.maven.published(group, artifact, version)
  if (!answer.found) return judge.stop('this version is not in the repositories the build reads')
  for (const { reason } of await advisories(judge.ctx, 'Maven', change.name, version, inUse(change))) {
    judge.stop(reason)
  }
  const old = change.old.filter((v) => v !== version)
  const fix = await securityFix(judge.ctx, 'Maven', change.name, old, version)
  const days = fix ? DAYS.security : change.added ? DAYS.brandNew : DAYS.release
  if (answer.published) judge.age(new Date(answer.published).toISOString(), days)
  else await judge.seen(`maven ${change.name}@${version}`, days)

  if (!change.added) return
  if (artifact.endsWith('.gradle.plugin')) judge.stop('a new Gradle plugin, which runs in the build')
  const groups = new Set([...(existing.get('maven')?.keys() ?? [])].map((n) => n.split(':')[0]))
  if (!groups.has(group)) judge.lookAlike(group, groups)
}

// Whether the commit was first checked about when the release was published, as the one a release
// is made of is: from a week before it to a day after
function releaseCommit(release, checked) {
  if (!release || !checked) return false
  const lead = Date.parse(release.published) - Date.parse(checked)
  return lead <= 7 * DAY && lead >= -DAY
}

// A commit an Action or a Swift package is pinned to: released by its own repository, long enough ago
async function released(judge, repository, sha, tag, days) {
  const { github } = judge.ctx.registries
  const tags = await github.tags(repository)
  const here = tags.filter((t) => t.sha === sha)
  if (here.length === 0) return judge.stop(`the commit is on no tag of ${repository}`)
  if (tag && !here.some((t) => t.name === tag)) {
    return judge.stop(`the commit is not on the tag ${tag} of ${repository}`)
  }
  const names = tag ? [tag] : here.map((t) => t.name)
  let release = null
  for (const name of names.slice(0, 5)) release ??= await github.release(repository, name)
  if (!(await github.onBranch(repository, sha, names[0]))) {
    judge.stop(`the commit is on no release branch of ${repository}`)
  }
  // The age is counted from the latest of the release's dates, the commit's and its first check
  const checked = await github.firstCheckDate(repository, sha)
  const dates = [release?.published, release?.updated, await github.commitDate(repository, sha), checked]
  const latest = dates.filter(Boolean).sort((a, b) => Date.parse(a) - Date.parse(b)).at(-1)
  judge.age(latest, days)
  // Where the release does not tie the commit to the tag, the guard also counts from the day it
  // first saw the three together
  if (!releaseCommit(release, checked)) {
    const key = `tag ${repository}@${names[0]}@${sha}`
    await judge.seen(key, days, 'no release of the tag was made with this commit')
  }
}

async function actions(judge, change) {
  const { action, ref, oldRef, oldTag } = change
  const repository = action.split('/').slice(0, 2).join('/')
  if (!/^[\w.-]+\/[\w.-]+$/.test(repository)) return judge.stop('not an Action the guard can look up')
  let sha = ref
  let tag = change.tag
  if (!SHA.test(ref)) {
    if (!BY_TAG.test(action) || !/^v\d+\.\d+\.\d+$/.test(ref)) {
      return judge.stop('not pinned to a commit')
    }
    const found = (await judge.ctx.registries.github.tags(repository)).find((t) => t.name === ref)
    if (!found) return judge.stop(`${repository} has no tag ${ref}`)
    sha = found.sha
    tag = ref
  }
  if (tag && tag === oldTag && ref !== oldRef) judge.stop(`the tag ${tag} now names another commit`)
  const version = tag?.replace(/^v/, '')
  let days = DAYS.release
  if (!version) judge.stop('no version comment beside the commit, so it cannot be compared')
  else {
    const before = oldTag?.replace(/^v/, '')
    const had = before ? await actionAdvisories(judge.ctx, action, before) : []
    for (const found of await actionAdvisories(judge.ctx, action, version)) {
      if (found.malware || !had.some((h) => h.id === found.id)) judge.stop(found.reason)
    }
    const fixed = had.some(
      (f) => f.id.startsWith('GHSA-') && fixedIn(f.advisory, 'GitHub Actions', repository, version),
    )
    if (fixed) days = DAYS.security
  }
  await released(judge, repository, sha, tag, days)
}

/** A Swift package's names in OSV, which compares them as written: the address's, and lower case. */
export function swiftNames(location) {
  const lower = repositoryOf(location)
  if (!lower) return []
  const written = String(location).slice(String(location).toLowerCase().lastIndexOf(lower)).slice(0, lower.length)
  return [...new Set([`github.com/${written}`, `github.com/${lower}`])]
}

async function swift(judge, change) {
  const repository = repositoryOf(change.location)
  if (!repository) return judge.stop('not from a GitHub repository, so it cannot be checked')
  const before = repositoryOf(change.oldLocation)
  if (before && before !== repository) judge.stop(`moved from ${before} to ${repository}`)
  if (change.added) judge.stop('a new Swift package, which the guard cannot vouch for')
  for (const name of swiftNames(change.location)) {
    for (const { reason } of await advisories(judge.ctx, 'SwiftURL', name, change.version, inUse(change))) {
      judge.stop(reason)
    }
  }
  await released(judge, repository, change.hash, change.tag, DAYS.release)
}

// An image: the registry has to serve this digest for its tag, and says when it was pushed, or the
// guard counts from the day it first saw it
async function image(judge, change) {
  const { ctx } = judge
  const name = change.name.slice('image '.length)
  const [, tag = 'latest', digest] = /^(?:([^@:]+)@?)?(sha256:[0-9a-f]{64})?$/.exec(change.version)
  const served = await ctx.registries.images.digest(name, tag)
  // Noted for as long as the registry serves it, so that a tag that moves on does not lose it
  const key = `served ${name}:${tag}@${digest}`
  if (digest && served !== digest) {
    if (!(await ctx.earlier(key)).includes('')) {
      return judge.stop(`the registry does not serve this digest for the tag ${tag}`)
    }
    return judge.seen(key, DAYS[change.kind], `the tag ${tag} names another image by now`)
  }
  if (served === null) return judge.stop(`the registry has no tag ${tag}`)
  if (digest) await ctx.seen(key)
  const pushed = await ctx.registries.images.pushed(name, tag, served)
  if (pushed) judge.age(pushed, DAYS[change.kind])
  else await judge.seen(`${change.name}@${change.version}`, DAYS[change.kind])
}

// A tool installed by version from crates.io
async function cargoTool(judge, change) {
  const published = await judge.ctx.registries.crates.version(change.name, change.version)
  if (!published) return judge.stop('this version is not on crates.io')
  if (published.yanked) judge.stop('this version has been yanked')
  const before = change.old === change.version ? undefined : change.old
  for (const { reason } of await advisories(judge.ctx, 'crates.io', change.name, change.version, { before })) {
    judge.stop(reason)
  }
  judge.age(published.published, DAYS[change.kind])
}

// An image or a tool; a toolchain, which nothing dates, is the same one as before (only its version
// may change) and is aged from the day the guard first saw it
async function pin(judge, change) {
  if (change.name.startsWith('image ')) return image(judge, change)
  if (change.name.startsWith('cargo-')) return cargoTool(judge, change)
  await judge.seen(`${change.name}@${change.version}`, DAYS[change.kind])
}

async function distribution(judge, change) {
  const actual = await judge.ctx.registries.maven.distributionSha256(change.zip)
  if (actual !== change.sha256) judge.stop('the pinned checksum is not the one Gradle publishes')
  await judge.seen(`gradle@${change.version}`, DAYS.release)
}

const pods = (judge) => judge.stop('a CocoaPods package from a registry, which the guard cannot check')

const RULES = { npm, pub, cargo, maven, actions, swift, pods, pin, distribution }

/** The findings against one change; none means it may merge. */
export async function judgeChange(ctx, change) {
  const subject =
    change.eco === 'actions'
      ? `${change.action}@${change.tag ?? change.ref}`
      : `${change.name}@${change.version}`
  const judge = new Judgement(ctx, subject, change.file)
  try {
    const known = NAMES[change.eco]
    const skipped = change.eco === 'pub' && ['sdk', 'path'].includes(change.source)
    if (known && !skipped && !(known.test(change.name) && VERSION.test(change.version))) {
      judge.stop('not a name or a version the guard can look up')
    } else {
      await RULES[change.eco](judge, change)
    }
  } catch (error) {
    if (error instanceof RegistryError) judge.wait(`could not be checked yet: ${error.message}`)
    else judge.stop(`could not be checked: ${error.message}`)
  }
  return judge.findings
}
