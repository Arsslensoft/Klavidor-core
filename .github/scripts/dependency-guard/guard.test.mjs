// Offline: every registry answer comes from testdata.mjs.
//   node --test .github/scripts/dependency-guard/guard.test.mjs
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { tarEntries } from './archive.mjs'
import { readEdit } from './edits.mjs'
import { checkRelease, guardFiles, marks, pullRequest, readTree, report } from './guard.mjs'
import { createHttp, RegistryError } from './http.mjs'
import { lockfileKind, npmReleasePaths, parseLockfile } from './lockfiles.mjs'
import { actionAdvisories, isTool, swiftNames } from './policy.mjs'
import { osvRegistry } from './registry-osv.mjs'
import {
  actionRepository,
  archiveOf,
  cargoLock,
  commit,
  context,
  crate,
  daysAgo,
  fakeHttp,
  gradleMetadata,
  hubImage,
  mavenArtifact,
  npmLock,
  npmPackage,
  paxRecord,
  pubLock,
  pubPackage,
  sha256,
  tarball,
  tarEntry,
  unreachable,
} from './testdata.mjs'
import { compareVersions, ignoredAdvisories, oneEditApart } from './versions.mjs'

const tree = (path, text) => ({
  lockfiles: [{ path, kind: lockfileKind(path), entries: parseLockfile(lockfileKind(path), text) }],
  uses: [],
})

// Judges one modified file, the base branch holding what it was
async function judge(path, before, after, web, options = {}) {
  const base = options.base ?? (lockfileKind(path) ? tree(path, before) : { lockfiles: [] })
  const ctx = context(web, { ...options, base })
  const { findings } = await guardFiles(ctx, [{ path, status: 'modified', before, after }], base)
  return findings
}

const reasons = (findings) => findings.map((f) => f.why).join('\n')

const held = (findings, kind, pattern) => {
  assert.ok(
    findings.some((f) => f.kind === kind && pattern.test(f.why)),
    `no ${kind} matching ${pattern} in:\n${reasons(findings)}`,
  )
}

describe('versions', () => {
  it('orders them as semver does', () => {
    assert.ok(compareVersions('1.10.0', '1.9.9') > 0)
    assert.ok(compareVersions('v2.0.0', '2.0.0-rc.1') > 0)
    assert.equal(compareVersions('1.0.0+5', '1.0.0'), 0)
  })

  it('finds names one edit apart', () => {
    for (const name of ['left-padd', 'lef-pad', 'left-pda', 'lift-pad']) {
      assert.ok(oneEditApart(name, 'left-pad'), name)
    }
    assert.ok(!oneEditApart('left-pad', 'left-pad'))
    assert.ok(!oneEditApart('right-pad', 'left-pad'))
  })

  it('reads what osv-scanner.toml sets aside, until its date', () => {
    const toml = `[[IgnoredVulns]]
id = "GHSA-aaaa"
[[IgnoredVulns]]
id = "GHSA-bbbb"
ignoreUntil = 2026-01-01
[[PackageOverrides]]
name = "g:a"
version = "1.0"
ecosystem = "Maven"
vulnerability.ignore = true
`
    const ignores = ignoredAdvisories(toml, new Date('2026-06-01'))
    assert.deepEqual([...ignores.ids], ['GHSA-aaaa'])
    assert.ok(ignores.packages.has('Maven g:a 1.0'))
  })
})

describe('npm', () => {
  const path = 'package-lock.json'
  const before = npmLock({ padder: '1.0.0' })
  const after = npmLock({ padder: '1.1.0' })

  const registry = (next = {}) => {
    const web = new Map()
    npmPackage(web, 'padder', { '1.0.0': { age: 200 }, '1.1.0': { age: 20, ...next } })
    return web
  }

  it('lets an old enough update from the same publisher through', async () => {
    assert.deepEqual(await judge(path, before, after, registry()), [])
  })

  it('holds one younger than 14 days, and 7 for a test tool', async () => {
    held(await judge(path, before, after, registry({ age: 13 })), 'wait', /13 days ago/)
    const web = new Map()
    npmPackage(web, 'vitest', { '1.0.0': { age: 200 }, '1.1.0': { age: 8 } })
    const lock = (version) => npmLock({ vitest: { version, dev: true } })
    assert.deepEqual(await judge(path, lock('1.0.0'), lock('1.1.0'), web), [])
  })

  it('takes the fix a GitHub advisory names after 3 days', async () => {
    const osv = [
      {
        id: 'GHSA-aaaa',
        package: { ecosystem: 'npm', name: 'padder' },
        versions: ['1.0.0'],
        fixed: '1.1.0',
      },
    ]
    assert.deepEqual(await judge(path, before, after, registry({ age: 4 }), { osv }), [])
  })

  it('stops a version reported as malware, ignored or not', async () => {
    const osv = [{ id: 'MAL-1', package: { ecosystem: 'npm', name: 'padder' }, versions: ['1.1.0'] }]
    const ignores = { ids: new Set(['MAL-1']), packages: new Set() }
    held(await judge(path, before, after, registry(), { osv, ignores }), 'stop', /malware/)
  })

  it('does not hold a version for an advisory the one in use has, malware apart', async () => {
    const on = (id) => [
      { id, package: { ecosystem: 'npm', name: 'padder' }, versions: ['1.0.0', '1.1.0'] },
    ]
    assert.deepEqual(await judge(path, before, after, registry(), { osv: on('GHSA-aaaa') }), [])
    held(await judge(path, before, after, registry(), { osv: on('MAL-1') }), 'stop', /malware/)
  })

  it('stops another publisher', async () => {
    held(await judge(path, before, after, registry({ by: 'mallory' })), 'stop', /mallory/)
  })

  it('stops provenance that vanished or moved', async () => {
    const web = new Map()
    npmPackage(web, 'padder', {
      '1.0.0': { age: 200, provenance: 'o/padder' },
      '1.1.0': { age: 20 },
    })
    held(await judge(path, before, after, web), 'stop', /provenance/)
    npmPackage(web, 'padder', {
      '1.0.0': { age: 200, provenance: 'o/padder' },
      '1.1.0': { age: 20, provenance: 'x/padder' },
    })
    held(await judge(path, before, after, web), 'stop', /x\/padder/)
  })

  const published = async (old, next) => {
    const web = new Map()
    npmPackage(web, 'padder', { '1.0.0': { age: 200, ...old }, '1.1.0': { age: 20, ...next } })
    return judge(path, before, after, web)
  }

  it('takes a version a workflow published from the repository of the one in use', async () => {
    const workflow = { trusted: true, provenance: 'o/padder' }
    assert.deepEqual(await published({ repository: 'o/padder' }, workflow), [])
    assert.deepEqual(await published({ provenance: 'o/padder' }, workflow), [])
    assert.deepEqual(await published(workflow, workflow), [])
    held(await published({ repository: 'o/padder' }, { trusted: true }), 'stop', /without provenance/)
    const other = { trusted: true, provenance: 'x/padder' }
    held(await published({ repository: 'o/padder' }, other), 'stop', /from x\/padder, not from o/)
    held(await published(workflow, other), 'stop', /no longer from o\/padder/)
    held(await published({}, workflow), 'stop', /a repository the version in use names/)
  })

  it('takes a new publisher only with provenance from that repository', async () => {
    const carol = { by: 'carol', provenance: 'o/padder' }
    assert.deepEqual(await published({ repository: 'o/padder' }, carol), [])
    held(await published({ repository: 'o/padder' }, { by: 'carol' }), 'stop', /carol, not the pub/)
    const elsewhere = { by: 'carol', provenance: 'x/padder' }
    held(await published({ repository: 'o/padder' }, elsewhere), 'stop', /x\/padder/)
  })

  it('stops a new install script', async () => {
    const web = registry({ script: true })
    const script = npmLock({ padder: { version: '1.1.0', script: true } })
    held(await judge(path, before, script, web), 'stop', /script/)
  })

  // The registry's document says nothing of a script here: the package holds it
  const ships = async (next, old) => {
    const web = new Map()
    npmPackage(web, 'padder', {
      '1.0.0': { age: 200, ships: old },
      '1.1.0': { age: 20, ships: next },
    })
    return judge(path, npmLock({ padder: '1.0.0' }), npmLock({ padder: '1.1.0' }), web)
  }

  it('reads the package for the scripts npm would run', async () => {
    const postinstall = { scripts: { postinstall: 'node setup.js' } }
    held(await ships(postinstall), 'stop', /postinstall: node setup\.js/)
    held(await ships({ files: { 'binding.gyp': '{}' } }), 'stop', /binding\.gyp/)
    assert.deepEqual(await ships(postinstall, postinstall), [])
    const other = { scripts: { postinstall: 'node other.js' } }
    held(await ships(other, postinstall), 'stop', /other\.js/)
  })

  it('holds a tarball that is not the one the lockfile names', async () => {
    const web = registry()
    web.set('https://registry.npmjs.org/padder/-/padder-1.1.0.tgz', tarball({ 'package/x': '' }))
    held(await judge(path, before, after, web), 'stop', /does not match its checksum/)
  })

  it('stops another checksum than the registry one', async () => {
    const forged = after.replace(/sha512-[^"]+/, 'sha512-AAAA')
    held(await judge(path, before, forged, registry()), 'stop', /checksum/)
  })

  it('stops a new package one letter from another, and holds a brand-new one', async () => {
    const web = registry()
    npmPackage(web, 'paddet', { '1.0.0': { age: 20 } }, { created: daysAgo(20) })
    const added = npmLock({ padder: '1.0.0', paddet: '1.0.0' })
    const findings = await judge(path, before, added, web)
    held(findings, 'stop', /one letter from padder/)
    held(findings, 'wait', /new package/)
  })

  it('takes a near name inside a scope that is in use', async () => {
    const web = registry()
    npmPackage(web, '@kit/core-x65', { '1.0.0': { age: 200 } })
    const old = npmLock({ padder: '1.0.0', '@kit/core-x64': '1.0.0' })
    const added = npmLock({ padder: '1.0.0', '@kit/core-x64': '1.0.0', '@kit/core-x65': '1.0.0' })
    assert.deepEqual(await judge(path, old, added, web), [])
  })

  it('holds what it cannot ask about, to try again', async () => {
    const web = new Map([['https://registry.npmjs.org/padder', unreachable()]])
    held(await judge(path, before, after, web), 'wait', /could not be checked yet/)
  })
})

describe('pub', () => {
  const path = 'pubspec.lock'
  const before = pubLock({ widgets_kit: '1.0.0' })
  const after = pubLock({ widgets_kit: '1.1.0' })
  const publishers = { widgets_kit: 'tools.example' }

  const registry = (options = {}, files = {}) => {
    const web = new Map()
    pubPackage(web, 'widgets_kit', { '1.0.0': { age: 200 }, '1.1.0': { age: 20, files } }, options)
    return web
  }

  it('lets an old enough update from the recorded publisher through', async () => {
    assert.deepEqual(await judge(path, before, after, registry(), { publishers }), [])
  })

  it('stops another publisher than the recorded one', async () => {
    const moved = registry({ publisher: 'other.example' })
    held(await judge(path, before, after, moved, { publishers }), 'stop', /other\.example/)
  })

  it('notes the publisher of a package the file lacks, and holds it to that one', async () => {
    const key = 'pub-publisher widgets_kit tools.example'
    held(await judge(path, before, after, registry()), 'wait', /not recorded yet; first seen 0 days/)
    const seen = { [key]: Date.parse(daysAgo(15)) }
    assert.deepEqual(await judge(path, before, after, registry(), { seen }), [])
    const moved = registry({ publisher: 'other.example' })
    held(await judge(path, before, after, moved, { seen }), 'stop', /was tools\.example/)
  })

  it('does the same for a package that is new here', async () => {
    const web = registry()
    pubPackage(web, 'gadgets', { '2.0.0': { age: 200 } })
    const added = pubLock({ widgets_kit: '1.0.0', gadgets: '2.0.0' })
    const found = await judge(path, before, added, web, { publishers })
    held(found, 'wait', /not recorded yet/)
    const seen = { 'pub-publisher gadgets tools.example': Date.parse(daysAgo(15)) }
    assert.deepEqual(await judge(path, before, added, web, { publishers, seen }), [])
  })

  it('stops a package with no verified publisher', async () => {
    const web = registry({ publisher: null, repository: 'https://github.com/o/widgets_kit' })
    held(await judge(path, before, after, web, { publishers }), 'stop', /no verified publisher/)
  })

  it('stops a package that stops coming from pub.dev', async () => {
    const away = (source) =>
      after.replace(/description:\n[^]*?source: hosted/, `description: x\n    source: ${source}`)
    for (const source of ['path', 'sdk']) {
      held(await judge(path, before, away(source), new Map()), 'stop', /now comes from/)
      assert.deepEqual(await judge(path, away(source), away(source).replace('1.1.0', '1.2.0'), new Map()), [])
    }
  })

  it('stops a new build hook', async () => {
    const hooked = registry({}, { 'hook/build.dart': 'void main() {}\n' })
    held(await judge(path, before, after, hooked, { publishers }), 'stop', /build hook/)
  })
})

describe('cargo', () => {
  const path = 'Cargo.lock'
  const before = cargoLock({ tidy: '1.0.0' })
  const after = cargoLock({ tidy: '1.0.1' })

  const update = (next, old = {}) => {
    const web = new Map()
    crate(web, 'tidy', '1.0.0', { age: 200, files: old })
    crate(web, 'tidy', '1.0.1', { age: 20, files: next })
    return judge(path, before, after, web)
  }
  const manifest = (rest) => ({ 'Cargo.toml': `[package]\nname = "tidy"\n${rest}` })

  it('checks age and checksum, and stops a new build script', async () => {
    assert.deepEqual(await update({}), [])
    held(await update({ 'build.rs': 'fn main() {}\n' }), 'stop', /build script/)
  })

  it('stops a crate that loses its source', async () => {
    const local = after.replace(/source = .*\nchecksum = .*\n/, '')
    held(await judge(path, before, local, new Map()), 'stop', /no source any more/)
  })

  it('finds a script or a macro however the manifest writes it', async () => {
    for (const rest of [
      '  build = "make.rs"\n',
      '"build" = "make.rs"\n',
      '[package.metadata.x]\nbuild = false\n[package]\nbuild = "make.rs"\n',
    ]) {
      held(await update(manifest(rest)), 'stop', /build script/)
    }
    held(await update(manifest('[lib]\ncrate-type = [\n  "proc-macro",\n]\n')), 'stop', /macro/)
    held(await update(manifest('lib = { proc_macro = true }\n')), 'stop', /macro/)
    held(await update(manifest('[lib]\n"crate\\u002dtype" = ["lib"]\n')), 'stop', /does not understand/)
    held(await update(manifest('[lib]\ncrate-type = ["proc\\u002dmacro"]\n')), 'stop', /not understand/)
  })

  it('does not take a setting the version in use has for a new one', async () => {
    const features = manifest('[features]\nproc-macro = ["quote/proc-macro"]\n')
    assert.deepEqual(await update(features, features), [])
    assert.deepEqual(await update(manifest('build = false\n[lib]\ncrate-type = ["rlib"]\n')), [])
    const macro = manifest('[features]\nproc-macro = ["quote/proc-macro"]\n[lib]\nproc-macro = true\n')
    held(await update(macro, features), 'stop', /macro run by the compiler/)
  })
})

describe('archives', () => {
  const names = (gzipped) => [...tarEntries(gzipped).keys()]

  it('reads long names, from a pax record and from the name prefix', () => {
    const long = `package/${'folder/'.repeat(20)}build.rs`
    assert.deepEqual(names(tarball({ [long]: 'x' })), [long])
    const gnu = tarEntry('././@LongLink', `${long}\0`, { type: 'L', magic: 'ustar  \0' })
    assert.deepEqual(names(archiveOf(gnu, tarEntry('short', 'x'))), [long])
    assert.deepEqual(names(archiveOf(tarEntry('b.rs', 'x', { prefix: 'a' }))), ['a/b.rs'])
  })

  it('does not take a name prefix from a header that has none', () => {
    const gnu = tarEntry('a/build.rs', 'x', { magic: 'ustar  \0', prefix: 'junk' })
    assert.deepEqual(names(archiveOf(gnu)), ['a/build.rs'])
    assert.deepEqual(names(archiveOf(tarEntry('a//./build.rs', 'x'))), ['a/build.rs'])
  })

  it('refuses what two readers could read differently', () => {
    const sized = tarEntry('PaxHeader', paxRecord('size', 0), { type: 'x' })
    assert.throws(() => names(archiveOf(sized, tarEntry('a', 'x'))), /size outside/)
    const broken = tarEntry('a', 'x')
    broken[0] ^= 1
    assert.throws(() => names(archiveOf(broken)), /damaged/)
    assert.throws(() => names(archiveOf(tarEntry('a', 'x', { type: 'S' }))), /does not read/)
    assert.throws(() => names(archiveOf(tarEntry('a/../../b', 'x'))), /leads out/)
  })

  it('reads past a block of zeros, and gives no contents for a name held twice', () => {
    const entries = tarEntries(
      archiveOf(tarEntry('a', 'x'), Buffer.alloc(512), tarEntry('b', 'y'), tarEntry('a', 'z')),
    )
    assert.deepEqual([...entries.keys()], ['a', 'b'])
    assert.throws(entries.get('a'), /twice/)
  })
})

describe('gradle', () => {
  const path = 'android/gradle/verification-metadata.xml'
  const of = (version, extra = {}) =>
    gradleMetadata([{ group: 'org.example', name: 'lib', version, ...extra }])

  const registry = (age = 20) => {
    const web = new Map()
    mavenArtifact(web, 'org.example', 'lib', '1.1.0', { age })
    return web
  }

  it('checks the pinned checksum against the repository', async () => {
    assert.deepEqual(await judge(path, of('1.0.0'), of('1.1.0'), registry()), [])
    const forged = of('1.1.0', { sha256: sha256('other') })
    held(await judge(path, of('1.0.0'), forged, registry()), 'stop', /checksum/)
    held(await judge(path, of('1.0.0'), of('1.1.0'), registry(2)), 'wait', /2 days ago/)
  })

  it('stops a change to how Gradle verifies', async () => {
    const loose = of('1.0.0').replace('<verify-metadata>true', '<verify-metadata>false')
    held(await judge(path, of('1.0.0'), loose, registry()), 'stop', /how Gradle verifies/)
  })
})

describe('actions and pinned versions', () => {
  const path = '.github/workflows/ci.yml'
  const step = (sha, tag) => `    steps:\n      - uses: acts/setup@${sha} # ${tag}\n`
  const before = step(commit('a'), 'v1.0.0')

  const registry = (age = 20) => {
    const web = new Map()
    actionRepository(web, 'acts/setup', {
      'v1.0.0': { sha: commit('a'), age: 200 },
      'v1.1.0': { sha: commit('b'), age },
    })
    return web
  }

  it('takes a commit that is on a released tag long enough', async () => {
    assert.deepEqual(await judge(path, before, step(commit('b'), 'v1.1.0'), registry()), [])
    held(await judge(path, before, step(commit('b'), 'v1.1.0'), registry(5)), 'wait', /5 days/)
  })

  it('holds an Action for a new advisory, not for one the version in use has', async () => {
    const on = (introduced) => {
      const affected = {
        package: { ecosystem: 'GitHub Actions', name: 'acts/setup' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced }] }],
      }
      return [{ id: 'GHSA-aaaa', affected: [affected] }]
    }
    const update = (osv) => judge(path, before, step(commit('b'), 'v1.1.0'), registry(), { osv })
    held(await update(on('1.1.0')), 'stop', /GHSA-aaaa/)
    assert.deepEqual(await update(on('1.0.0')), [])
  })

  it('stops a commit on no tag, and another Action', async () => {
    held(await judge(path, before, step(commit('c'), 'v1.1.0'), registry()), 'stop', /no tag/)
    const other = step(commit('b'), 'v1.1.0').replace('acts/setup', 'acta/setup')
    held(await judge(path, before, other, registry()), 'stop', /more than a version/)
  })

  // One new tag, v1.1.0, as `t` describes it
  const released = async (t, seen) => {
    const web = new Map()
    actionRepository(web, 'acts/setup', {
      'v1.0.0': { sha: commit('a'), age: 200 },
      'v1.1.0': { sha: commit('b'), age: 20, ...t },
    })
    return judge(path, before, step(commit('b'), 'v1.1.0'), web, { seen })
  }
  const key = `tag acts/setup@v1.1.0@${commit('b')}`
  const first = (days) => ({ [key]: Date.parse(daysAgo(days)) })

  it('also counts from its first sight what no release ties to the tag', async () => {
    for (const t of [
      { release: null },
      { checked: null },
      // Checked long before the release, and long after it: not what the release was made of
      { age: 40, checked: 40, release: 20 },
      { release: 200 },
    ]) {
      held(await released(t), 'wait', /no release of the tag was made with this commit/)
      assert.deepEqual(await released(t, first(15)), [], JSON.stringify(t))
    }
  })

  it('counts an edited release from the edit', async () => {
    held(await released({ edited: 2 }), 'wait', /2 days ago/)
  })

  it('stops a commit that is on no release branch', async () => {
    const web = registry()
    web.set(`https://api.github.com/repos/acts/setup/compare/main...${commit('b')}?per_page=1`, {
      status: 'diverged',
    })
    held(await judge(path, before, step(commit('b'), 'v1.1.0'), web), 'stop', /no release branch/)
  })

  it('stops a tag that names another commit than before', async () => {
    const web = registry()
    held(await judge(path, before, step(commit('b'), 'v1.0.0'), web), 'stop', /names another commit/)
  })

  const digest = (letter) => `sha256:${letter.repeat(64)}`
  const from = (image, letter) => `FROM ${image}@${digest(letter)}\n`
  const update = (image, web, seen) =>
    judge('docker/Dockerfile', from(image, 'a'), from(image, 'b'), web, { seen })
  const hub = (letter, age) => {
    const web = new Map()
    hubImage(web, 'debian', '13', { digest: digest(letter), age })
    return web
  }

  it('asks the registry for the digest of a tag, and when it was pushed', async () => {
    assert.deepEqual(await update('debian:13', hub('b', 20)), [])
    held(await update('debian:13', hub('b', 3)), 'wait', /published 3 days ago/)
    held(await update('debian:13', hub('c', 20)), 'stop', /does not serve this digest/)
    held(await update('debian:13', new Map()), 'stop', /does not serve this digest/)
  })

  it('keeps counting a digest it saw on the tag once the tag has moved on', async () => {
    const key = `served debian:13@${digest('b')}`
    const seen = (days) => ({ [key]: Date.parse(daysAgo(days)) })
    held(await update('debian:13', hub('c', 1), seen(2)), 'wait', /another image by now/)
    assert.deepEqual(await update('debian:13', hub('c', 1), seen(15)), [])
  })

  it('counts an image whose registry gives no date from first sight', async () => {
    const image = 'ghcr.io/o/base'
    const url = `https://ghcr.io/v2/o/base/manifests/3`
    const challenge = 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:o/base:pull"'
    const web = new Map([
      [
        url,
        ({ headers }) =>
          headers.authorization === 'Bearer anonymous'
            ? { headers: { 'docker-content-digest': digest('b') } }
            : { status: 401, headers: { 'www-authenticate': challenge } },
      ],
      [
        'https://ghcr.io/token?service=ghcr.io&scope=repository%3Ao%2Fbase%3Apull',
        { token: 'anonymous' },
      ],
    ])
    held(await update(`${image}:3`, web), 'wait', /first seen 0 days ago/)
    const key = `image ${image}@3@${digest('b')}`
    assert.deepEqual(await update(`${image}:3`, web, { [key]: Date.parse(daysAgo(15)) }), [])
  })

  it('judges a tool installed by version as the crate it is', async () => {
    const run = (version) => `        with:\n          tool: cargo-vet@${version}\n`
    const tool = async (age, yanked = false) => {
      const web = new Map()
      crate(web, 'cargo-vet', '0.10.1', { age })
      if (yanked) {
        const answer = web.get('https://crates.io/api/v1/crates/cargo-vet/0.10.1')
        answer.version.yanked = true
      }
      return judge(path, run('0.10.0'), run('0.10.1'), web)
    }
    assert.deepEqual(await tool(20), [])
    held(await tool(2), 'wait', /2 days ago/)
    held(await tool(20, true), 'stop', /yanked/)
    held(await judge(path, run('0.10.0'), run('0.10.9'), new Map()), 'stop', /not on crates\.io/)
  })

  it('takes the commit of a Flutter release with its version', () => {
    const pin = (letter, version) => `FLUTTER_COMMIT: "${commit(letter)}" # release ${version}\n`
    const edit = readEdit(path, pin('a', '3.50.3'), pin('b', '3.50.4'))
    assert.deepEqual(edit.problems, [])
    assert.deepEqual(
      edit.pins.map((p) => [p.name, p.version]),
      [['flutter-commit', commit('b')]],
    )
  })

  it('lets nothing but the version change', () => {
    const json = (version, script) =>
      JSON.stringify({ scripts: { test: script }, devDependencies: { padder: version } }, null, 2)
    assert.deepEqual(readEdit('package.json', json('1.0.0', 'x'), json('1.1.0', 'x')).problems, [])
    assert.equal(readEdit('package.json', json('1.0.0', 'x'), json('1.1.0', 'y')).problems.length, 1)
    const run = 'run: curl https://example.com | sh\n'
    assert.equal(readEdit(path, 'run: make\n', run).problems.length, 1)
  })

  it('stops a version value that no dependency takes', () => {
    const file = (v) => `val kitVersion = "${v}"\nval other = "org.example:kit:1.0"\n`
    assert.match(readEdit('android/build.gradle.kts', file('1.0'), file('1.1')).problems[0], /kitVersion/)
  })

  it('takes the coordinates a Gradle build file newly names', () => {
    const file = (v) => `val kitVersion = "${v}"\nimplementation("org.example:kit:$kitVersion")\n`
    assert.deepEqual(readEdit('android/build.gradle.kts', file('1.0'), file('1.1')).coordinates, [
      { group: 'org.example', artifact: 'kit', version: '1.1' },
    ])
  })
})

describe('an advisory with a range that has no end', () => {
  // GHSA-vqf5-2xx6-9wfm as api.osv.dev answers it, without its texts: 3.x was fixed, and the range
  // of 2.x never was
  const entry = (events, bound) => ({
    package: { name: 'github/codeql-action', ecosystem: 'GitHub Actions' },
    ranges: [{ type: 'ECOSYSTEM', events }],
    database_specific: bound ? { last_known_affected_version_range: bound } : {},
  })
  const advisory = (affected) => [{ id: 'GHSA-vqf5-2xx6-9wfm', aliases: ['CVE-2025-24362'], affected }]
  const three = entry([{ introduced: '3.26.11' }, { fixed: '3.28.3' }], '<= 3.28.2')
  const two = (bound) => entry([{ introduced: '2.26.11' }], bound)
  const affected = async (version, entries) => {
    const ctx = context(new Map(), { osv: advisory(entries) })
    return (await actionAdvisories(ctx, 'github/codeql-action/init', version)).length > 0
  }

  it('judges each major by its own range', async () => {
    const whole = [three, two('< 3.0.0')]
    for (const version of ['2.26.11', '2.28.0', '3.26.11', '3.28.2']) {
      assert.ok(await affected(version, whole), version)
    }
    for (const version of ['2.26.10', '3.28.3', '3.29.0', '4.39.7']) {
      assert.ok(!(await affected(version, whole)), version)
    }
  })

  it('ends it at the last known affected version, or before a later fixed major', async () => {
    assert.ok(!(await affected('3.0.0', [two('< 3.0.0')])))
    assert.ok(!(await affected('4.39.7', [three, two()])))
    assert.ok(await affected('4.39.7', [two()]))
    assert.ok(await affected('4.39.7', [two('some other wording')]))
  })
})

describe('release', () => {
  const lock = npmLock({ padder: '1.0.0' })
  const of = (id) => [{ id, package: { ecosystem: 'npm', name: 'padder' }, versions: ['1.0.0'] }]

  it('refuses malware and advisories, but not what is set aside', async () => {
    const check = async (id, ids = []) => {
      const ignores = { ids: new Set(ids), packages: new Set() }
      const ctx = context(new Map(), { osv: of(id), ignores })
      return (await checkRelease(ctx, tree('package-lock.json', lock))).findings
    }
    held(await check('MAL-1', ['MAL-1']), 'stop', /malware/)
    held(await check('GHSA-aaaa'), 'stop', /advisory/)
    assert.deepEqual(await check('GHSA-aaaa', ['GHSA-aaaa']), [])
  })

  const checked = async (lockfiles, osv, uses = []) => {
    const found = await checkRelease(context(new Map(), { osv }), { lockfiles, uses })
    return found.findings.map((f) => [f.subject, f.kind])
  }
  const on = (id, ecosystem, name, ...versions) => ({ id, package: { ecosystem, name }, versions })

  it('only warns of an advisory on what builds or tests, never of malware', async () => {
    const lockfiles = tree(
      'package-lock.json',
      npmLock({ padder: '1.0.0', bundler: { version: '2.0.0', dev: true } }),
    ).lockfiles
    const advisory = on('GHSA-aaaa', 'npm', 'bundler', '2.0.0')
    assert.deepEqual(await checked(lockfiles, [advisory]), [['bundler@2.0.0', 'warn']])
    const malware = { ...advisory, aliases: ['MAL-2'] }
    assert.deepEqual(await checked(lockfiles, [malware]), [['bundler@2.0.0', 'stop']])
  })

  it('judges the highest version of a Gradle dependency', async () => {
    const lib = (version) => ({ group: 'org.example', name: 'lib', version })
    const { lockfiles } = tree('gradle/verification-metadata.xml', gradleMetadata([lib('1.9'), lib('1.10')]))
    const of = (version) => on('GHSA-aaaa', 'Maven', 'org.example:lib', version)
    assert.deepEqual(await checked(lockfiles, [of('1.9')]), [['org.example:lib@1.9', 'warn']])
    assert.deepEqual(await checked(lockfiles, [of('1.10')]), [['org.example:lib@1.10', 'stop']])
  })

  it('only warns of an advisory on an Action, never of malware, with or without a version', async () => {
    const used = (tag) => [{ path: 'ci.yml', action: 'acts/setup', ref: commit('a'), tag }]
    const report = (id) => [on(id, 'GitHub Actions', 'acts/setup')]
    assert.deepEqual(await checked([], report('GHSA-aaaa'), used('v1.0.0')), [
      ['acts/setup@v1.0.0', 'warn'],
    ])
    assert.deepEqual(await checked([], report('GHSA-aaaa'), used(null)), [
      ['acts/setup@no version', 'warn'],
    ])
    assert.deepEqual(await checked([], report('MAL-1'), used(null)), [
      ['acts/setup@no version', 'stop'],
    ])
  })

  it('asks of a Swift package as its address writes it, and in lower case', () => {
    assert.deepEqual(swiftNames('https://github.com/Acme/Kit.git'), [
      'github.com/Acme/Kit',
      'github.com/acme/kit',
    ])
  })

  it('finds the lockfiles and Actions of a checkout', () => {
    const root = mkdtempSync(join(tmpdir(), 'guard-'))
    try {
      mkdirSync(join(root, '.github/workflows'), { recursive: true })
      writeFileSync(join(root, 'package-lock.json'), lock)
      writeFileSync(
        join(root, '.github/workflows/ci.yml'),
        `      - uses: acts/setup@${commit('a')} # v1.0.0\n`,
      )
      const found = readTree(root)
      assert.equal(found.lockfiles.length, 1)
      assert.deepEqual(
        found.uses.map((u) => [u.action, u.tag]),
        [['acts/setup', 'v1.0.0']],
      )
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('a pull request', () => {
  const api = 'https://api.github.com/repos/o/r'
  const head = commit('b')
  const lock = (version) => npmLock({ padder: version })

  // Runs the guard over a pull request that changes `files`, main holding padder 1.0.0
  async function run(files, { web = new Map(), comment = true } = {}) {
    const root = mkdtempSync(join(tmpdir(), 'guard-'))
    npmPackage(web, 'padder', { '1.0.0': { age: 200 }, '1.1.0': { age: 20 } })
    web.set(`${api}/compare/main...${head}`, { merge_base_commit: { sha: commit('a') }, files })
    web.set(`${api}/issues/7/comments?per_page=100&page=1`, [])
    web.set(`${api}/issues?creator=github-actions%5Bbot%5D&state=all&per_page=100&page=1`, [])
    const http = fakeHttp(web)
    const values = { repo: 'o/r', pr: '7', head, 'base-ref': 'main', 'base-dir': root, comment }
    const log = console.log
    console.log = () => {}
    try {
      writeFileSync(join(root, 'package-lock.json'), lock('1.0.0'))
      return { status: await pullRequest(values, 'token', http), posted: http.posted }
    } finally {
      console.log = log
      rmSync(root, { recursive: true, force: true })
    }
  }
  const changed = (web = new Map()) => {
    const at = (ref, version) => web.set(`${api}/contents/package-lock.json?ref=${ref}`, lock(version))
    at(commit('a'), '1.0.0')
    at(head, '1.1.0')
    return web
  }
  const modified = { filename: 'package-lock.json', status: 'modified' }

  it('passes what passes and says nothing', async () => {
    assert.deepEqual(await run([modified], { web: changed() }), { status: 0, posted: [] })
  })

  it('holds a file it cannot read, and says so on the pull request', async () => {
    const { status, posted } = await run([modified])
    assert.equal(status, 1)
    assert.equal(posted.length, 1)
    assert.match(posted[0].body.body, /is unreadable/)
  })

  it('holds a pull request of more files than it reads, and one of none', async () => {
    const many = Array.from({ length: 300 }, () => modified)
    const { status, posted } = await run(many, { web: changed() })
    assert.equal(status, 1)
    assert.match(posted[0].body.body, /more files than the guard reads/)
    assert.equal((await run([])).status, 1)
  })

  it('writes nothing unless asked to comment', async () => {
    assert.deepEqual(await run([modified], { comment: false }), { status: 1, posted: [] })
  })

  it('fails without what it needs', async () => {
    await assert.rejects(pullRequest({ repo: 'o/r', pr: '7' }, 'token'), /--pr needs/)
  })
})

describe('files the guard judges', () => {
  const findings = async (files, base = { lockfiles: [] }) =>
    (await guardFiles(context(new Map(), { base }), files, base)).findings

  it('stops a file it does not know, and one added or removed', async () => {
    const npmrc = { path: '.npmrc', status: 'modified', before: 'registry=a\n', after: 'registry=b\n' }
    held(await findings([npmrc]), 'stop', /more than a version/)
    held(await findings([{ path: 'evil.sh', status: 'added' }]), 'stop', /is added/)
    held(await findings([{ path: 'CODEOWNERS', status: 'removed' }]), 'stop', /is removed/)
  })

  it('holds a version a build file asks for that has no checksums yet', async () => {
    const build = (v) => `implementation("org.example:kit:${v}")\n`
    const metadata = tree('gradle/verification-metadata.xml', gradleMetadata([]))
    const file = { path: 'app/build.gradle.kts', status: 'modified' }
    const found = await findings([{ ...file, before: build('1.0'), after: build('1.1') }], metadata)
    held(found, 'wait', /checksums are not in/)
  })

  it('counts a tool as what ships where something that ships needs it', () => {
    const packages = {
      '': { dependencies: { kit: '1' }, devDependencies: { vitest: '1', eslint: '1' } },
      'node_modules/kit': { dependencies: { vitest: '1' } },
      'node_modules/vitest': {},
      'node_modules/eslint': {},
    }
    const released = npmReleasePaths(JSON.stringify({ packages }), (name) => isTool('npm', name))
    assert.deepEqual([...released], ['node_modules/kit', 'node_modules/vitest'])
  })
})

describe('OSV', () => {
  it('follows the pages of an answer', async () => {
    const asked = []
    const osv = osvRegistry({
      async json(_, options) {
        const { queries } = JSON.parse(options.body)
        asked.push(queries[0].page_token ?? null)
        const more = asked.length === 1 ? { next_page_token: 'next' } : {}
        return { results: [{ vulns: [{ id: `GHSA-${asked.length}` }], ...more }] }
      },
    })
    assert.deepEqual(await osv.query([{ ecosystem: 'npm', name: 'a' }]), [['GHSA-1', 'GHSA-2']])
    assert.deepEqual(asked, [null, 'next'])
  })

  it('refuses an answer that leaves a question out', async () => {
    const osv = osvRegistry({ json: async () => ({ results: [] }) })
    await assert.rejects(osv.query([{ ecosystem: 'npm', name: 'a' }]), RegistryError)
  })

  it('passes over a withdrawn advisory, and never over one that is malware by an alias', async () => {
    const check = async (extra, ids = []) => {
      const package_ = { ecosystem: 'npm', name: 'padder' }
      const advisory = { id: 'GHSA-aaaa', affected: [{ package: package_ }], ...extra }
      const ignores = { ids: new Set(ids), packages: new Set() }
      const ctx = context(new Map(), { osv: [advisory], ignores })
      const lockfiles = tree('package-lock.json', npmLock({ padder: '1.0.0' })).lockfiles
      return (await checkRelease(ctx, { lockfiles, uses: [] })).findings.map((f) => f.why)
    }
    assert.deepEqual(await check({ withdrawn: '2026-01-01T00:00:00Z' }), [])
    assert.deepEqual(await check({ aliases: ['CVE-1'] }, ['CVE-1']), [])
    assert.deepEqual(await check({ aliases: ['MAL-1'] }, ['GHSA-aaaa']), [
      'reported as malware (GHSA-aaaa)',
    ])
  })
})

describe('the first sightings', () => {
  const bot = { login: 'github-actions[bot]' }
  const title = 'Dependency guard: first sightings'
  const note = (keys, { user = bot, age = 20, edited = false } = {}) => ({
    user,
    created_at: daysAgo(age),
    updated_at: daysAgo(edited ? 1 : age),
    body: `<!-- dependency-guard:seen ${JSON.stringify(keys)} -->\nFirst seen:`,
  })

  // A repository with those issues and comments, which records what the guard writes
  function repository(issues, comments, { refuses = 0 } = {}) {
    const written = []
    let left = refuses
    return {
      written,
      issuesBy: async () => issues,
      comments: async (_, number) => comments[number] ?? [],
      createIssue: async (_, name) => (written.push(['issue', name]), { number: 9 }),
      createComment: async (_, number, body) => {
        if (left-- > 0) throw new RegistryError('the issue is locked')
        written.push(['comment', number, body])
      },
      lockIssue: async (_, number) => written.push(['lock', number]),
      unlockIssue: async (_, number) => written.push(['unlock', number]),
    }
  }

  it("counts only the bot's own unedited comments, in the bot's own issue", async () => {
    const github = repository(
      [
        { number: 2, title, user: { login: 'someone' } },
        { number: 3, title, user: bot, pull_request: {} },
        { number: 5, title, user: bot },
      ],
      {
        2: [note(['forged'])],
        5: [
          note(['kept']),
          note(['by another'], { user: { login: 'someone' } }),
          note(['changed'], { edited: true }),
        ],
      },
    )
    const sightings = marks(github, 'o/r')
    assert.equal(await sightings.first('kept'), Date.parse(daysAgo(20)))
    for (const key of ['forged', 'by another', 'changed']) {
      assert.equal(await sightings.first(key), null, key)
    }
  })

  it('opens a locked issue for them, and writes what a name cannot break', async () => {
    const github = repository([], {})
    const sightings = marks(github, 'o/r')
    assert.equal(await sightings.first('odd --> name'), null)
    await sightings.write()
    assert.deepEqual(github.written.slice(0, 2), [
      ['issue', title],
      ['lock', 9],
    ])
    const [, , body] = github.written[2]
    const again = repository([{ number: 9, title, user: bot }], {
      9: [{ user: bot, created_at: daysAgo(3), updated_at: daysAgo(3), body }],
    })
    assert.equal(await marks(again, 'o/r').first('odd --> name'), Date.parse(daysAgo(3)))
  })

  it('unlocks the issue only to write, when it is refused there', async () => {
    const github = repository([{ number: 5, title, user: bot }], {}, { refuses: 1 })
    const sightings = marks(github, 'o/r')
    await sightings.first('a')
    await sightings.write()
    assert.deepEqual(
      github.written.map(([what]) => what),
      ['unlock', 'comment', 'lock'],
    )
  })
})

describe('the auto-merge workflow', () => {
  // Named dependabot-auto-merge.yml, or dependabot-automerge.yml in the app's repository
  const folder = new URL('../../workflows/', import.meta.url)
  const name = readdirSync(folder).find((file) => /^dependabot-auto-?merge\.yml$/.test(file))
  const text = readFileSync(new URL(name, folder), 'utf8')
  const job = (id) => text.split(/^ {2}(?=[\w-]+:\n)/m).find((part) => part.startsWith(`${id}:\n`))
  const step = (part, title) => part.split(/^ {6}- /m).find((s) => s.startsWith(`name: ${title}\n`))

  it('reads the packages in a job that holds no secret and cannot write contents', () => {
    const guard = job('guard')
    assert.match(guard, /dependency-guard\.mjs/)
    assert.match(guard, /^ {6}contents: read$/m)
    assert.doesNotMatch(guard, /contents: write|secrets\.|uses:/)
    assert.doesNotMatch(job('auto-merge'), /dependency-guard\.mjs|uses:/)
  })

  it('approves and merges only the commit the guard passed', () => {
    assert.match(job('guard'), /passed=false\n\s+if \[ "\$status" -eq 0 \]; then passed=true; fi/)
    const merge = job('auto-merge')
    assert.match(merge, /needs: guard\n/)
    const approve = step(merge, 'Approve as the code owner')
    assert.match(approve, /if: env\.PASSED == 'true'/)
    assert.match(approve, /-f event=APPROVE -f commit_id="\$HEAD_SHA" -f body="\$APPROVAL"/)
    const turnOn = step(merge, 'Merge when the required checks pass')
    assert.match(turnOn, /if: env\.PASSED == 'true'/)
    assert.match(turnOn, /--auto --squash --match-head-commit "\$HEAD_SHA"/)
    assert.equal(merge.match(/event=APPROVE/g).length, 1)
  })

  it('checks those set to merge again, and takes back what it gave', () => {
    assert.doesNotMatch(job('guard'), /autoMergeRequest/)
    const back = step(job('auto-merge'), 'Take back the approval and the auto-merge')
    assert.match(back, /if: env\.PASSED != 'true'/)
    assert.match(back, /--disable-auto/)
    assert.match(back, /dismissals/)
  })
})

describe('the guard itself', () => {
  it('does not pass when it is not told what to check', () => {
    const script = fileURLToPath(new URL('../dependency-guard.mjs', import.meta.url))
    assert.equal(spawnSync(process.execPath, [script]).status, 2)
  })

  it('writes names so that nobody is mentioned', () => {
    const text = report([{ kind: 'stop', subject: '@a/b@1.0.0', file: 'x', why: 'by @c' }], 1)
    assert.ok(text.includes('`@a/b@1.0.0`'))
    assert.ok(!text.includes(' @c'))
  })

  it('writes a reason on one line, with no markup or link of its own', () => {
    const why = 'runs [this](https://example.org)\n::error::x <b>'
    const text = report([{ kind: 'stop', subject: 'a`b\n', file: 'x', why }], 1)
    assert.ok(!text.includes('\n::'))
    assert.ok(!text.includes('https://'))
    assert.ok(text.includes('\\[this\\]'))
    assert.ok(text.includes('\\<b\\>'))
    assert.ok(text.includes("`a'b `"))
  })

  it('calls a download that is too large no matter of waiting', async () => {
    const body = { [Symbol.asyncIterator]: async function* () { yield { length: 300 * 1024 * 1024 } } }
    const http = createHttp({ fetch: async () => ({ status: 200, ok: true, body }) })
    await assert.rejects(http.bytes('https://registry.npmjs.org/a'), (error) => {
      assert.ok(!(error instanceof RegistryError))
      return /larger/.test(error.message)
    })
  })

  it('judges a change two files make once, as what ships when either makes it so', async () => {
    // A test tool waits 7 days where it is one, 14 where something that ships needs it too
    const lock = (version, dev) => npmLock({ vitest: { version, dev } })
    const web = new Map()
    npmPackage(web, 'vitest', { '1.0.0': { age: 200 }, '1.1.0': { age: 8 } })
    const files = [
      ['a/package-lock.json', true],
      ['b/package-lock.json', false],
    ].map(([path, dev]) => ({
      path,
      status: 'modified',
      before: lock('1.0.0', dev),
      after: lock('1.1.0', dev),
    }))
    const base = { lockfiles: [] }
    const result = await guardFiles(context(web, { base }), files, base)
    assert.equal(result.judged, 1)
    held(result.findings, 'wait', /after 14/)
  })

  it('retries a registry that fails, and takes 404 as an answer', async () => {
    let calls = 0
    const answer = (status) => ({ status, ok: status === 200, json: async () => ({ status }) })
    const statuses = [503, 200, 404]
    const http = createHttp({ fetch: async () => answer(statuses[calls++]), sleep: async () => {} })
    assert.deepEqual(await http.json('https://registry.npmjs.org/a'), { status: 200 })
    assert.equal(await http.json('https://registry.npmjs.org/b'), null)
    const down = createHttp({ fetch: async () => answer(500), sleep: async () => {}, attempts: 2 })
    await assert.rejects(down.json('https://registry.npmjs.org/a'), RegistryError)
  })
})
