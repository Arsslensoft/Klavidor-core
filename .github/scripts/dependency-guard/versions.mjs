// Version order, look-alike names, and the advisories a repository has set aside.

/** Compares two versions as semver does; a leading "v" is ignored. */
export function compareVersions(a, b) {
  const split = (text) => {
    const [core, ...pre] = String(text).replace(/^v/, '').split('+')[0].split('-')
    return { core: core.split('.'), pre: pre.join('-').split('.').filter(Boolean) }
  }
  const part = (x, y) => {
    const numbers = /^\d+$/.test(x) && /^\d+$/.test(y)
    if (numbers) return Math.sign(Number(x) - Number(y))
    return x < y ? -1 : x > y ? 1 : 0
  }
  const [x, y] = [split(a), split(b)]
  for (let i = 0; i < Math.max(x.core.length, y.core.length); i++) {
    const order = part(x.core[i] ?? '0', y.core[i] ?? '0')
    if (order) return order
  }
  if (!x.pre.length || !y.pre.length) return Math.sign(y.pre.length - x.pre.length)
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    if (x.pre[i] === undefined) return -1
    if (y.pre[i] === undefined) return 1
    const order = part(x.pre[i], y.pre[i])
    if (order) return order
  }
  return 0
}

/** Whether one insertion, deletion, substitution or swap of neighbours turns a into b. */
export function oneEditApart(a, b) {
  if (a === b || Math.abs(a.length - b.length) > 1) return false
  let start = 0
  while (start < a.length && a[start] === b[start]) start++
  if (a.length === b.length) {
    const swapped = a[start] === b[start + 1] && a[start + 1] === b[start]
    return (
      a.slice(start + 1) === b.slice(start + 1) || (swapped && a.slice(start + 2) === b.slice(start + 2))
    )
  }
  const [long, short] = a.length > b.length ? [a, b] : [b, a]
  return long.slice(start + 1) === short.slice(start)
}

/** The advisories osv-scanner.toml sets aside: { ids: Set, packages: Set of "eco name version" }. */
export function ignoredAdvisories(toml, now) {
  const ids = new Set()
  const packages = new Set()
  for (const block of (toml ?? '').split(/^(?=\[\[)/m)) {
    const value = (key) =>
      new RegExp(`^${key.replace('.', '\\.')}\\s*=\\s*"?([^"\\n#]+?)"?\\s*(?:#.*)?$`, 'm').exec(
        block,
      )?.[1]
    const until = value('ignoreUntil') ?? value('effectiveUntil')
    if (until && new Date(until) < now) continue
    if (block.startsWith('[[IgnoredVulns]]') && value('id')) ids.add(value('id'))
    if (block.startsWith('[[PackageOverrides]]') && value('vulnerability.ignore') === 'true') {
      packages.add(`${value('ecosystem')} ${value('name')} ${value('version')}`)
    }
  }
  return { ids, packages }
}
