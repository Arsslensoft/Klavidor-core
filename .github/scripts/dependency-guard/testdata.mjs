// Made-up packages in the shapes the registries answer in, and a stand-in for the network that
// serves them. The package names and versions exist nowhere. Each shape is the one the matching
// registry-*.mjs file describes.
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'

import { registries } from './guard.mjs'
import { RegistryError } from './http.mjs'

export const NOW = Date.parse('2026-06-01T00:00:00Z')
export const daysAgo = (days) => new Date(NOW - days * 24 * 60 * 60 * 1000).toISOString()
export const sha256 = (text) => createHash('sha256').update(text).digest('hex')
export const commit = (letter) => letter.repeat(40)

/** One entry of a tar file: a header with its checksum, and the body. */
export function tarEntry(name, text, { type = '0', magic = 'ustar\u000000', prefix = '' } = {}) {
  const body = Buffer.from(text)
  const header = Buffer.alloc(512)
  header.write(name, 0, 100)
  header.write(`${body.length.toString(8).padStart(11, '0')}\0`, 124)
  header.write(type, 156)
  header.write(magic, 257, 'latin1')
  header.write(prefix, 345, 155)
  header.fill(' ', 148, 156)
  const sum = header.reduce((total, byte) => total + byte, 0)
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148)
  return Buffer.concat([header, body, Buffer.alloc((512 - (body.length % 512)) % 512)])
}

/** A pax record, whose length counts itself. */
export function paxRecord(key, value) {
  const rest = ` ${key}=${value}\n`
  let length = rest.length + 1
  while (`${length}${rest}`.length !== length) length = `${length}${rest}`.length
  return `${length}${rest}`
}

export const archiveOf = (...entries) => gzipSync(Buffer.concat([...entries, Buffer.alloc(1024)]))

/** A .tar.gz of { name: text }, a name too long for its header in a pax record before it. */
export const tarball = (files) =>
  archiveOf(
    ...Object.entries(files).flatMap(([name, text]) =>
      name.length > 99
        ? [tarEntry('PaxHeader', paxRecord('path', name), { type: 'x' }), tarEntry(name, text)]
        : [tarEntry(name, text)],
    ),
  )

/**
 * An http.mjs that answers from `web`, a Map of address to value; an address it lacks is a 404, and
 * an Error as a value is thrown. `osv` holds the advisories: { id, package: { ecosystem, name },
 * versions?: [affected], fixed?, aliases? }, or a whole advisory as OSV answers it.
 */
export function fakeHttp(web, osv = []) {
  const posted = []
  const read = async (url) => {
    const value = web.get(url)
    if (value instanceof Error) throw value
    return value ?? null
  }
  const affects = (entry, query) =>
    (entry.affected ?? [entry]).some(
      ({ package: named }) =>
        named.ecosystem === query.package.ecosystem && named.name === query.package.name,
    ) && (!query.version || !entry.versions || entry.versions.includes(query.version))
  return {
    posted,
    async json(url, options = {}) {
      if (url === 'https://api.osv.dev/v1/querybatch') {
        const { queries } = JSON.parse(options.body)
        return {
          results: queries.map((q) => ({
            vulns: osv.filter((entry) => affects(entry, q)).map((entry) => ({ id: entry.id })),
          })),
        }
      }
      const advisory = /^https:\/\/api\.osv\.dev\/v1\/vulns\/(.+)$/.exec(url)
      if (advisory) {
        const entry = osv.find((e) => e.id === decodeURIComponent(advisory[1]))
        if (!entry) return null
        if (entry.affected) return entry
        const events = [{ introduced: '0' }, ...(entry.fixed ? [{ fixed: entry.fixed }] : [])]
        return {
          id: entry.id,
          aliases: entry.aliases ?? [],
          affected: [{ package: entry.package, ranges: [{ type: 'SEMVER', events }] }],
        }
      }
      if (options.method) {
        posted.push({ method: options.method, url, body: JSON.parse(options.body) })
        return {}
      }
      return read(url)
    },
    text: read,
    bytes: read,
    async digest(url) {
      const value = await read(url)
      return value === null ? null : { sha256: sha256(value), lastModified: null }
    },
    head: read,
    async headers(url, options) {
      let value = await read(url)
      if (typeof value === 'function') value = value(options)
      if (value === null) return null
      return { status: value.status ?? 200, headers: new Map(Object.entries(value.headers)) }
    },
  }
}

export const unreachable = () => new RegistryError('the registry answered 503')

/** A context for guardFiles over the fake network. */
export function context(web, { osv = [], base, publishers = null, ignores, seen = {} } = {}) {
  const http = fakeHttp(web, osv)
  const existing = new Map()
  for (const { entries } of base?.lockfiles ?? []) {
    for (const entry of entries) {
      if (!existing.has(entry.eco)) existing.set(entry.eco, new Map())
      existing.get(entry.eco).set(entry.name, new Set([entry.version]))
    }
  }
  return {
    registries: registries(http, 'token'),
    now: NOW,
    ignores: ignores ?? { ids: new Set(), packages: new Set() },
    publishers,
    existing,
    seen: async (key) => seen[key] ?? null,
    earlier: async (prefix) =>
      Object.keys(seen)
        .filter((key) => key.startsWith(prefix))
        .map((key) => key.slice(prefix.length)),
  }
}

// ---- npm ----

// The tarball of each package the fake registry has been given, for the lockfiles' checksums
const tarballs = new Map()

const npmTarball = (name, version, { scripts = {}, files = {} } = {}) =>
  tarball({
    'package/package.json': JSON.stringify({ name, version, scripts }),
    ...Object.fromEntries(Object.entries(files).map(([f, text]) => [`package/${f}`, text])),
  })

export const integrity = (name, version) => {
  const bytes = tarballs.get(`${name}@${version}`) ?? npmTarball(name, version)
  return `sha512-${createHash('sha512').update(bytes).digest('base64')}`
}

const tgz = (name, version) =>
  `https://registry.npmjs.org/${name}/-/${name.split('/').at(-1)}-${version}.tgz`

/**
 * A packument of `name` and its tarballs; each version is { age, by, script, provenance, ships,
 * trusted, repository }, `ships` being the { scripts, files } of a package that says otherwise than
 * the registry, and `trusted` a version a workflow published.
 */
export function npmPackage(web, name, versions, { created = daysAgo(900) } = {}) {
  const document = { time: { created }, versions: {} }
  for (const [version, v] of Object.entries(versions)) {
    document.time[version] = daysAgo(v.age)
    const scripts = v.script ? { postinstall: 'node setup.js' } : {}
    const bytes = npmTarball(name, version, v.ships ?? { scripts })
    tarballs.set(`${name}@${version}`, bytes)
    web.set(tgz(name, version), bytes)
    document.versions[version] = {
      _npmUser: v.trusted
        ? { name: 'GitHub Actions', trustedPublisher: { id: 'github' } }
        : { name: v.by ?? 'alice' },
      ...(v.repository ? { repository: { url: `git+https://github.com/${v.repository}.git` } } : {}),
      scripts,
      dist: {
        integrity: integrity(name, version),
        tarball: tgz(name, version),
        ...(v.provenance ? { attestations: { provenance: {} } } : {}),
      },
    }
    if (!v.provenance) continue
    const statement = {
      predicate: {
        buildDefinition: {
          externalParameters: { workflow: { repository: `https://github.com/${v.provenance}` } },
        },
      },
    }
    web.set(`https://registry.npmjs.org/-/npm/v1/attestations/${name}@${version}`, {
      attestations: [
        {
          predicateType: 'https://slsa.dev/provenance/v1',
          bundle: {
            dsseEnvelope: { payload: Buffer.from(JSON.stringify(statement)).toString('base64') },
          },
        },
      ],
    })
  }
  web.set(`https://registry.npmjs.org/${name.replaceAll('/', '%2f')}`, document)
}

/** A package-lock.json of { name: version } or { name: { version, script, dev } }. */
export function npmLock(dependencies) {
  const root = { dependencies: {}, devDependencies: {} }
  const packages = { '': root }
  for (const [name, value] of Object.entries(dependencies)) {
    const v = typeof value === 'string' ? { version: value } : value
    root[v.dev ? 'devDependencies' : 'dependencies'][name] = v.version
    packages[`node_modules/${name}`] = {
      version: v.version,
      resolved: tgz(name, v.version),
      integrity: integrity(name, v.version),
      ...(v.script ? { hasInstallScript: true } : {}),
      ...(v.dev ? { dev: true } : {}),
    }
  }
  return `${JSON.stringify({ lockfileVersion: 3, packages }, null, 2)}\n`
}

// ---- pub ----

/** pub.dev's answers for `name`; each version is { age, files }. */
export function pubPackage(web, name, versions, { publisher = 'tools.example', repository } = {}) {
  const list = []
  for (const [version, v] of Object.entries(versions)) {
    list.push({
      version,
      published: daysAgo(v.age),
      archive_sha256: sha256(`${name}@${version}`),
      pubspec: repository ? { repository } : {},
    })
    web.set(
      `https://pub.dev/api/archives/${name}-${version}.tar.gz`,
      tarball({ 'pubspec.yaml': `name: ${name}\n`, ...v.files }),
    )
  }
  web.set(`https://pub.dev/api/packages/${name}`, { versions: list })
  web.set(`https://pub.dev/api/packages/${name}/publisher`, { publisherId: publisher })
}

export function pubLock(dependencies) {
  const entries = Object.entries(dependencies).map(
    ([name, version]) => `  ${name}:
    dependency: "direct main"
    description:
      name: ${name}
      sha256: "${sha256(`${name}@${version}`)}"
      url: "https://pub.dev"
    source: hosted
    version: "${version}"
`,
  )
  return `packages:\n${entries.join('')}sdks:\n  dart: ">=3.0.0 <4.0.0"\n`
}

// ---- crates.io ----

export function crate(web, name, version, { age, files = {} }) {
  const address = `https://crates.io/api/v1/crates/${name}`
  web.set(`${address}/${version}`, {
    version: { created_at: daysAgo(age), checksum: sha256(`${name}@${version}`), yanked: false },
  })
  web.set(address, { crate: { created_at: daysAgo(900) } })
  const inside = { 'Cargo.toml': `[package]\nname = "${name}"\n`, ...files }
  web.set(
    `https://static.crates.io/crates/${name}/${name}-${version}.crate`,
    tarball(
      Object.fromEntries(Object.entries(inside).map(([f, t]) => [`${name}-${version}/${f}`, t])),
    ),
  )
}

export const cargoLock = (dependencies) =>
  `version = 4\n\n${Object.entries(dependencies)
    .map(
      ([name, version]) => `[[package]]
name = "${name}"
version = "${version}"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "${sha256(`${name}@${version}`)}"
`,
    )
    .join('\n')}`

// ---- Container registries ----

const HUB = 'https://registry-1.docker.io/v2/library'

/** Docker Hub's answers for one tag of an official image, pushed `age` days ago. */
export function hubImage(web, name, tag, { digest, age }) {
  web.set(`${HUB}/${name}/manifests/${tag}`, { headers: { 'docker-content-digest': digest } })
  web.set(`https://hub.docker.com/v2/repositories/library/${name}/tags/${tag}`, {
    digest,
    tag_last_pushed: daysAgo(age),
  })
}

// ---- Maven ----

export function mavenArtifact(web, group, artifact, version, { age, jar = 'jar' }) {
  const base = 'https://repo.maven.apache.org/maven2'
  const at = `${base}/${group.replaceAll('.', '/')}/${artifact}/${version}`
  web.set(`${at}/${artifact}-${version}.pom`, {
    lastModified: new Date(Date.parse(daysAgo(age))).toUTCString(),
  })
  web.set(`${at}/${artifact}-${version}.jar`, jar)
}

export const gradleMetadata = (components) => `<?xml version="1.0" encoding="UTF-8"?>
<verification-metadata>
   <configuration>
      <verify-metadata>true</verify-metadata>
      <verify-signatures>false</verify-signatures>
   </configuration>
   <components>
${components
  .map(
    (c) => `      <component group="${c.group}" name="${c.name}" version="${c.version}">
         <artifact name="${c.name}-${c.version}.jar">
            <sha256 value="${c.sha256 ?? sha256('jar')}" origin="Generated by Gradle"/>
         </artifact>
      </component>`,
  )
  .join('\n')}
   </components>
</verification-metadata>
`

// ---- GitHub ----

/**
 * An Action's tags: { tag: { sha, age } }, each with a release as old as its commit and a check as
 * old. `release`, `edited` and `checked` set other ages; null leaves the release or the check out.
 */
export function actionRepository(web, repository, tags) {
  const api = `https://api.github.com/repos/${repository}`
  web.set(`${api}/tags?per_page=100&page=1`, [
    ...Object.entries(tags).map(([name, t]) => ({ name, commit: { sha: t.sha } })),
  ])
  web.set(api, { default_branch: 'main' })
  for (const [name, t] of Object.entries(tags)) {
    const { release = t.age, edited = release, checked = t.age } = t
    if (release !== null) {
      const answer = { published_at: daysAgo(release), updated_at: daysAgo(edited), draft: false }
      web.set(`${api}/releases/tags/${name}`, answer)
    }
    web.set(`${api}/commits/${t.sha}`, { commit: { committer: { date: daysAgo(t.age) } } })
    web.set(`${api}/commits/${t.sha}/check-suites?per_page=100`, {
      check_suites: checked === null ? [] : [{ created_at: daysAgo(checked) }],
    })
    web.set(`${api}/compare/main...${t.sha}?per_page=1`, { status: 'behind' })
  }
}
