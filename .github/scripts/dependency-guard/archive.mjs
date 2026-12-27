// Reads the names, and on request the contents, of a .tar.gz (an npm or pub package, a crate) without
// unpacking anything: a pull request's packages are data here, and nothing of them is run.
//
// npm, cargo and pub each have their own reader, and they differ at the edges. So whatever they
// could read differently is refused, or counted as present: a wrong header checksum, a size given
// outside the header, an entry type with a layout of its own, what follows a block of zeros.
import { gunzipSync } from 'node:zlib'

const MAX_UNPACKED = 600 * 1024 * 1024
// Plain files; links, devices and directories, which hold nothing; long names and pax records
const FILES = ['', '0', '7']
const EMPTY = ['1', '2', '3', '4', '5', '6']
const HEADERS = ['x', 'g', 'L', 'K']

const damaged = () => new Error('a damaged archive')

// The records of a pax header: "<length> <key>=<value>\n", the length counting the whole record
function paxRecords(body) {
  const records = new Map()
  for (let at = 0; at < body.length; ) {
    const space = body.indexOf(32, at)
    const length = Number(body.toString('latin1', at, space))
    if (space < 0 || !Number.isInteger(length) || length <= space - at + 1 || at + length > body.length) {
      throw damaged()
    }
    const record = body.toString('utf8', space + 1, at + length - 1)
    records.set(record.split('=', 1)[0], record.slice(record.indexOf('=') + 1))
    at += length
  }
  return records
}

function checksumHolds(header) {
  let sum = 0
  for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : header[i]
  return parseInt(header.toString('latin1', 148, 156), 8) === sum
}

const refused = (why) => () => {
  throw new Error(why)
}

/** A Map of file name to a function giving its contents. */
export function tarEntries(gzipped) {
  const data = gunzipSync(gzipped, { maxOutputLength: MAX_UNPACKED })
  const entries = new Map()
  let longName = null
  for (let at = 0; at + 512 <= data.length; ) {
    const header = data.subarray(at, at + 512)
    at += 512
    if (header.every((byte) => byte === 0)) continue
    if (!checksumHolds(header)) throw damaged()
    const field = (from, to) => header.subarray(from, to).toString('utf8').replace(/\0.*$/s, '')
    const size = parseInt(field(124, 136).trim() || '0', 8)
    const type = field(156, 157)
    if (!Number.isSafeInteger(size) || size < 0 || at + size > data.length) throw damaged()
    if (![...FILES, ...EMPTY, ...HEADERS].includes(type) || (EMPTY.includes(type) && size > 0)) {
      throw new Error('an archive with an entry the guard does not read')
    }
    const body = data.subarray(at, at + size)
    at += Math.ceil(size / 512) * 512
    if (type === 'x' || type === 'g') {
      const records = paxRecords(body)
      if (records.has('size')) throw new Error('an archive that gives a size outside its entry')
      if (type === 'x') longName = records.get('path') ?? longName
      continue
    }
    if (type === 'L') {
      longName = body.toString('utf8').replace(/\0.*$/s, '')
      continue
    }
    if (type === 'K') continue
    // Only a POSIX header has a name prefix; GNU keeps other things in those bytes
    const posix = header.toString('latin1', 257, 265) === 'ustar\u000000'
    const prefix = posix ? field(345, 500) : ''
    const written = longName ?? (prefix ? `${prefix}/${field(0, 100)}` : field(0, 100))
    longName = null
    const parts = written.split('/').filter((part) => part !== '' && part !== '.')
    if (parts.includes('..')) throw new Error('an archive with a path that leads out of it')
    if (type === '5' || written.endsWith('/')) continue
    const name = parts.join('/')
    if (entries.has(name)) entries.set(name, refused(`the archive holds ${name} twice`))
    else if (!FILES.includes(type)) entries.set(name, refused(`${name} is not a plain file`))
    else entries.set(name, () => body.toString('utf8'))
  }
  return entries
}
