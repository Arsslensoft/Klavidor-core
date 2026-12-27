// Reads each kind of lockfile into one shape: a list of
// { eco, name, version, hash, ...what only that kind has }.

const KINDS = {
  'package-lock.json': 'npm',
  'pubspec.lock': 'pub',
  'pubspec.free.lock': 'pub',
  'Cargo.lock': 'cargo',
  'verification-metadata.xml': 'gradle',
  'Package.resolved': 'swift',
  'Podfile.lock': 'pods',
}

export const lockfileKind = (path) => KINDS[path.split('/').at(-1)] ?? null

export function parseLockfile(kind, text) {
  if (!text) return []
  return { npm, pub, cargo, gradle, swift, pods }[kind](text)
}

function npm(text) {
  const lock = JSON.parse(text)
  if (lock.lockfileVersion < 2 || !lock.packages) {
    throw new Error('this package-lock.json is in a format the guard does not read')
  }
  return Object.entries(lock.packages)
    .filter(([path]) => path !== '')
    .map(([path, entry]) => ({
      eco: 'npm',
      path,
      name: entry.name ?? path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length),
      version: entry.version ?? '',
      hash: entry.integrity ?? '',
      resolved: entry.resolved ?? '',
      installScript: Boolean(entry.hasInstallScript),
      // npm's own mark for what only devDependencies need
      dev: Boolean(entry.dev),
      local: Boolean(entry.link) || !path.startsWith('node_modules/'),
      bundled: Boolean(entry.inBundle),
    }))
}

/**
 * The paths of a package-lock.json that something other than a test or lint tool needs: what ships,
 * and what builds what ships.
 */
export function npmReleasePaths(text, isTool) {
  const packages = JSON.parse(text).packages ?? {}
  const root = packages[''] ?? {}
  const find = (from, name) => {
    for (let at = from; ; at = at.slice(0, Math.max(0, at.lastIndexOf('/node_modules/')))) {
      const path = at ? `${at}/node_modules/${name}` : `node_modules/${name}`
      if (packages[path]) return path
      if (!at) return null
    }
  }
  const seen = new Set()
  const visit = (from, names) => {
    for (const name of names) {
      const path = find(from, name)
      if (!path || seen.has(path)) continue
      seen.add(path)
      const entry = packages[path]
      visit(path, [
        ...Object.keys(entry.dependencies ?? {}),
        ...Object.keys(entry.optionalDependencies ?? {}),
        ...Object.keys(entry.peerDependencies ?? {}),
      ])
    }
  }
  visit('', [
    ...Object.keys(root.dependencies ?? {}),
    ...Object.keys(root.optionalDependencies ?? {}),
    ...Object.keys(root.devDependencies ?? {}).filter((name) => !isTool(name)),
  ])
  return seen
}

// pubspec.lock is YAML of one fixed shape, which pub writes
function pub(text) {
  const packages = []
  let current = null
  let inside = false
  const unquote = (value) => value.replace(/^"(.*)"$/, '$1')
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      inside = line.startsWith('packages:')
      continue
    }
    if (!inside || !line.trim()) continue
    const name = /^ {2}([\w.]+):\s*$/.exec(line)
    if (name) {
      current = { eco: 'pub', name: name[1], version: '', hash: '', source: '', description: {} }
      packages.push(current)
      continue
    }
    const field = /^( {4}| {6})([\w-]+):\s*(.*?)\s*$/.exec(line)
    if (!field || !current) throw new Error(`a line of pubspec.lock the guard does not read: ${line}`)
    const [, indent, key, raw] = field
    const value = unquote(raw)
    if (indent.length === 6) current.description[key] = value
    else if (key === 'dependency') current.dependency = value
    else if (key === 'source') current.source = value
    else if (key === 'version') current.version = value
    else if (key === 'description' && value) current.description = { name: value }
  }
  for (const entry of packages) entry.hash = entry.description.sha256 ?? ''
  return packages
}

function cargo(text) {
  return text
    .split(/^\[\[package\]\]\s*$/m)
    .slice(1)
    .map((block) => {
      const value = (key) => new RegExp(`^${key} = "([^"]*)"`, 'm').exec(block)?.[1] ?? ''
      return {
        eco: 'cargo',
        name: value('name'),
        version: value('version'),
        hash: value('checksum'),
        source: value('source'),
      }
    })
}

const attributes = (tag) =>
  Object.fromEntries([...tag.matchAll(/([\w-]+)="([^"]*)"/g)].map((m) => [m[1], m[2]]))

/** Everything of a verification-metadata.xml but its list of components. */
export function gradleSettings(text) {
  return (text ?? '').replace(/<components>.*<\/components>/s, '').replace(/\s+/g, ' ')
}

// One entry per artifact: the version's checksums, as Gradle accepts any of them
function gradle(text) {
  if (text.includes('<!--')) throw new Error('verification-metadata.xml holds a comment')
  const list = /<components>(.*)<\/components>/s.exec(text)?.[1] ?? ''
  const entries = []
  let component = null
  let entry = null
  for (const [tag, closing, element] of list.matchAll(/<(\/?)([\w-]+)[^>]*>/g)) {
    if (closing) continue
    const found = attributes(tag)
    if (element === 'component') {
      component = found
    } else if (element === 'artifact' && component) {
      entry = {
        eco: 'maven',
        name: `${component.group}:${component.name}`,
        group: component.group,
        artifact: component.name,
        version: component.version,
        file: found.name,
        hashes: [],
        other: false,
      }
      entries.push(entry)
    } else if ((element === 'sha256' || element === 'also-trust') && entry) {
      entry.hashes.push(found.value)
    } else if (entry) {
      entry.other = true
    } else {
      throw new Error(`an element of verification-metadata.xml the guard does not read: ${element}`)
    }
  }
  for (const each of entries) each.hash = each.hashes.join(' ')
  return entries
}

function swift(text) {
  const lock = JSON.parse(text)
  const pins = lock.pins ?? lock.object?.pins
  if (!pins) throw new Error('this Package.resolved is in a format the guard does not read')
  return pins.map((pin) => ({
    eco: 'swift',
    name: pin.identity ?? pin.package,
    version: pin.state.version ?? pin.state.revision,
    tag: pin.state.version ?? null,
    hash: pin.state.revision,
    location: pin.location ?? pin.repositoryURL,
  }))
}

// Pods that come from a registry; those of a local path are the app's own
function pods(text) {
  const section = (title) =>
    new RegExp(`^${title}:\\n((?:[ \\t]+.*\\n?)+)`, 'm').exec(text)?.[1] ?? ''
  const local = new Set(
    [...section('EXTERNAL SOURCES').matchAll(/^ {2}"?([^":\n]+)"?:\n {4}:path:/gm)].map((m) => m[1]),
  )
  const sums = new Map(
    [...section('SPEC CHECKSUMS').matchAll(/^ {2}"?([^":\n]+)"?: (\S+)/gm)].map((m) => [m[1], m[2]]),
  )
  const found = []
  for (const [, full, version] of section('PODS').matchAll(/^ {2}- "?([^ "]+) \(([^)]+)\)/gm)) {
    const name = full.split('/')[0]
    if (local.has(name)) continue
    found.push({ eco: 'pods', name, version, hash: sums.get(name) ?? '' })
  }
  return found
}
