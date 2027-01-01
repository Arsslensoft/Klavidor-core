// What a pull request may change outside its lockfiles: version numbers and checksums the guard
// knows how to check, and nothing else. Everything a change names that way comes back to be judged;
// a line that changes in any other way is a problem, and the pull request is left to the owner.

const NUMBER = String.raw`\d+\.\d+\.\d+`

// Each pattern captures, in the group "version" (and "tag"), the only part of its text that may
// change. What it does not capture, the name among it, has to stay as it was.
const flutter = (before, after = '') => ({
  name: 'flutter',
  re: new RegExp(`${before}(?<version>${NUMBER})${after}`, 'dg'),
})

const PINS = [
  {
    name: 'action',
    files: /^\.github\/.*\.ya?ml$/,
    re: /uses:\s*(?<action>[\w.-]+\/[\w./-]+)@(?<version>[\w.-]+)(?:[ \t]+#[ \t]*(?<tag>\S+))?/dg,
  },
  {
    name: 'image',
    re: /(?<image>(?:[\w.-]+(?::\d+)?\/)*[a-z0-9._-]+)(?::(?<tag>[\w.-]+))?@(?<version>sha256:[0-9a-f]{64})/dg,
  },
  {
    // The images the end-to-end tests run against, which carry no digest; never shipped
    name: 'image',
    files: /^(deploy\/e2e|tools\/sso-gate)\//,
    re: /image:\s*(?<image>[\w./-]+):(?<version>v?\d[\w.-]*)\s*$/dg,
  },
  { name: 'node', re: /node-version:\s*(?<version>\d+(?:\.\d+)*)/dg },
  { name: 'dart', files: /^\.github\//, re: new RegExp(`\\bsdk:\\s*(?<version>${NUMBER})`, 'dg') },
  {
    name: 'rust',
    files: /^rust-toolchain\.toml$/,
    re: new RegExp(`^channel\\s*=\\s*"(?<version>${NUMBER})"`, 'dg'),
  },
  { name: 'cargo-vet', re: new RegExp(`tool:\\s*cargo-vet@(?<version>${NUMBER})`, 'dg') },
  {
    name: 'cargo-about',
    re: new RegExp(`--version[ =](?<version>${NUMBER})(?=[^\\n]*\\bcargo-about)`, 'dg'),
  },
  { name: 'cargo-about', re: new RegExp(`CARGO_ABOUT_VERSION="(?<version>${NUMBER})"`, 'dg') },
  flutter('\\bflutter-'),
  flutter('\\bFlutter '),
  flutter('Flutter SDK, version '),
  flutter('--branch ', ' https://github\\.com/flutter/flutter'),
  flutter('klavidor-flutter:'),
  flutter('\\bflutter@'),
  flutter('flutter_linux_'),
  { name: 'flutter-archive', re: /(?<version>[0-9a-f]{64}) {2}\/tmp\/flutter\.tar\.xz/dg },
  // The commit of a Flutter release, with its version ("tag") beside it
  { name: 'flutter-commit', re: /FLUTTER_COMMIT: "(?<version>[0-9a-f]{40})" # release (?<tag>\d+\.\d+\.\d+)/dg },
]

/** The line with every part a pattern lets change replaced, and what the patterns matched. */
function mask(line, patterns) {
  const spans = []
  const matches = []
  for (const pattern of patterns) {
    pattern.re.lastIndex = 0
    for (const match of line.matchAll(pattern.re)) {
      const changeable = ['version', 'tag'].filter((group) => match.indices.groups[group])
      for (const group of changeable) spans.push(match.indices.groups[group])
      matches.push({ name: pattern.name, at: match.index, groups: match.groups })
    }
  }
  spans.sort((a, b) => a[0] - b[0] || b[1] - a[1])
  let text = ''
  let end = 0
  for (const [from, to] of spans) {
    if (from < end) continue
    text += `${line.slice(end, from)}\u0001`
    end = to
  }
  return { text: text + line.slice(end), matches }
}

// The dependency tables of a Cargo.toml or a pubspec.yaml: a version may change there only
function sections(lines, path) {
  let inside = false
  return lines.map((line) => {
    if (path.endsWith('Cargo.toml')) {
      const table = /^\s*\[+([^\]]+)\]+/.exec(line)
      if (table) inside = /(^|\.)(dev-|build-)?dependencies(\.|$)/.test(table[1].trim())
    } else {
      const key = /^([\w-]+):/.exec(line)
      if (key) inside = /^(dependencies|dev_dependencies|dependency_overrides)$/.test(key[1])
    }
    return inside
  })
}

const RANGE = String.raw`[\^~=<>\d][\w.+\-^~=<>,*| ]*`

const MANIFESTS = {
  'Cargo.toml': [
    { re: new RegExp(`\\bversion\\s*=\\s*"(?<version>${RANGE})"`, 'dg') },
    { re: new RegExp(`^[\\w-]+\\s*=\\s*"(?<version>${RANGE})"`, 'dg') },
  ],
  'pubspec.yaml': [
    { re: /^ {2}\w+:\s*["']?(?<version>[\^<>=\d][\w.+\-^<>= ]*?)["']?\s*(?:#.*)?$/dg },
  ],
}

const GRADLE = [
  { re: /["'][\w.-]+:[\w.-]+:(?<version>\d[\w.+-]*)["']/dg },
  { re: /\bid\s*\(?\s*["'][\w.-]+["']\s*\)?\s+version\s+["'](?<version>\d[\w.+-]*)["']/dg },
  { re: /\bkotlin\s*\(\s*["'][\w.-]+["']\s*\)\s+version\s+["'](?<version>\d[\w.+-]*)["']/dg },
  { re: /\bval\s+\w*[Vv]ersion\s*=\s*"(?<version>\d[\w.+-]*)"/dg },
]

const WRAPPER = [
  { re: /distributionUrl=https\\:\/\/services\.gradle\.org\/distributions\/gradle-(?<version>\d[\w.-]*)-(?:all|bin)\.zip$/dg },
  { re: /distributionSha256Sum=(?<version>[0-9a-f]{64})$/dg },
]

/** The Maven coordinates a Gradle build file names, its own version values filled in. */
export function gradleCoordinates(text) {
  const values = new Map(
    [...text.matchAll(/\bval\s+(\w+)\s*=\s*"([\w.+-]+)"/g)].map((m) => [m[1], m[2]]),
  )
  const filled = text
    .replace(/^\s*\/\/.*$/gm, '')
    .replace(/\$\{?(\w+)\}?/g, (whole, name) => values.get(name) ?? whole)
  const found = new Map()
  const add = (group, artifact, version) =>
    found.set(`${group}:${artifact}:${version}`, { group, artifact, version })
  for (const [, g, a, v] of filled.matchAll(/["']([\w.-]+):([\w.-]+):(\d[\w.+-]*)["']/g)) add(g, a, v)
  const plugins = /\bid\s*\(?\s*["']([\w.-]+)["']\s*\)?\s+version\s+["'](\d[\w.+-]*)["']/g
  for (const [, id, v] of filled.matchAll(plugins)) add(id, `${id}.gradle.plugin`, v)
  const kotlin = /\bkotlin\s*\(\s*["']([\w.-]+)["']\s*\)\s+version\s+["'](\d[\w.+-]*)["']/g
  for (const [, name, v] of filled.matchAll(kotlin)) {
    const id = `org.jetbrains.kotlin.${name}`
    add(id, `${id}.gradle.plugin`, v)
  }
  return found
}

// The Gradle version values among the changed lines that no coordinate the guard reads takes, so
// that nothing would be judged for them
function unusedValues(before, after, head) {
  const coordinates = (text) => [...gradleCoordinates(text).keys()].join()
  const unused = []
  for (const [i, line] of after.entries()) {
    const name = line !== before[i] && /\bval\s+(\w+)\s*=\s*"[\w.+-]+"/.exec(line)?.[1]
    if (!name) continue
    const value = new RegExp(`(\\bval\\s+${name}\\s*=\\s*")[\\w.+-]+"`, 'g')
    if (coordinates(head) === coordinates(head.replace(value, '$10.0.0-probe"'))) unused.push(name)
  }
  return unused
}

function packageJson(base, head) {
  const SECTIONS = [
    'dependencies',
    'devDependencies',
    'optionalDependencies',
    'peerDependencies',
    'overrides',
  ]
  const range = /^\$?[\^~=<>v*]*\s*\d[\w.+\-^~=<>,*| ]*$/
  const problems = []
  const compare = (a, b, path, versions) => {
    if (JSON.stringify(a) === JSON.stringify(b)) return
    const objects = [a, b].every((v) => v && typeof v === 'object' && !Array.isArray(v))
    if (objects) {
      if (Object.keys(a).join() !== Object.keys(b).join()) {
        problems.push(`adds, removes or moves an entry of ${path || 'the file'}`)
        return
      }
      for (const key of Object.keys(a)) {
        const within = versions || (!path && SECTIONS.includes(key))
        compare(a[key], b[key], path ? `${path}.${key}` : key, within)
      }
    } else if (!versions || typeof b !== 'string' || !range.test(b)) {
      problems.push(`changes ${path} to something other than a version`)
    }
  }
  compare(JSON.parse(base), JSON.parse(head), '', false)
  return problems
}

/**
 * What one changed file (not a lockfile) changes: { problems, actions, pins, coordinates,
 * distribution }.
 */
export function readEdit(path, base, head) {
  const result = { problems: [], actions: [], pins: [], coordinates: [], distribution: null }
  const file = path.split('/').at(-1)
  if (file === 'package.json') {
    result.problems = packageJson(base, head)
    return result
  }
  const gradle = /\.gradle(\.kts)?$/.test(file)
  const wrapper = file === 'gradle-wrapper.properties'
  const manifest = MANIFESTS[file]
  const patterns =
    manifest ??
    (gradle
      ? GRADLE
      : wrapper
        ? WRAPPER
        : PINS.filter((pattern) => !pattern.files || pattern.files.test(path)))

  const [before, after] = [base.split('\n'), head.split('\n')]
  if (before.length !== after.length) {
    result.problems.push('adds or removes lines, which a version update does not')
    return result
  }
  const inside = manifest ? sections(after, path) : null
  for (let i = 0; i < after.length; i++) {
    if (before[i] === after[i]) continue
    const usable = !inside || inside[i] ? patterns : []
    const [was, is] = [mask(before[i], usable), mask(after[i], usable)]
    if (was.text !== is.text) {
      result.problems.push(`line ${i + 1} changes more than a version the guard can check`)
      continue
    }
    if (manifest || gradle || wrapper) continue
    is.matches.forEach((match, index) => {
      const old = was.matches[index]?.groups ?? {}
      const { action, image, version, tag } = match.groups
      if (old.version === version && old.tag === tag) return
      if (match.name === 'action') {
        result.actions.push({ action, ref: version, tag, oldRef: old.version, oldTag: old.tag, file: path })
        return
      }
      if (image) {
        const variant = (text) => (text ?? '').replace(/^v?\d+(\.\d+)*/, '')
        if (variant(old.tag) !== variant(tag)) {
          result.problems.push(`${image} moves from the variant ${old.tag} to ${tag}`)
        }
      }
      result.pins.push({
        name: image ? `image ${image}` : match.name,
        version: image && tag ? `${tag}@${version}` : version,
        old: old.version,
        kind: /^(deploy\/e2e|tools\/sso-gate)\//.test(path) ? 'tool' : 'release',
        file: path,
      })
    })
  }
  if (gradle) {
    for (const name of unusedValues(before, after, head)) {
      result.problems.push(`changes ${name}, which no dependency the guard reads takes`)
    }
    const old = gradleCoordinates(base)
    result.coordinates = [...gradleCoordinates(head)]
      .filter(([key]) => !old.has(key))
      .map(([, coordinate]) => coordinate)
  }
  if (wrapper && base !== head) {
    const url = /gradle-(\d[\w.-]*)-(all|bin)\.zip/.exec(head)
    const sum = /^distributionSha256Sum=([0-9a-f]{64})$/m.exec(head)
    if (!url || !sum) result.problems.push('pins Gradle without an address and a SHA-256')
    else result.distribution = { version: url[1], file: `gradle-${url[1]}-${url[2]}.zip`, sha256: sum[1] }
  }
  return result
}
