#!/usr/bin/env node
// Fails when code uses P-256, Ed25519, X25519, RSA or ristretto255 in a file that the list beside it
// does not name. Each line of the list is a path and the reason: the post-quantum partner, the outside
// party that needs it, or why it is left as it is. A path ending in "/" covers the folder, and one
// starting with "*" every path with that ending: both are for tests and development tools only.
//
//   node .github/scripts/check-classical-crypto.mjs [root] [list]
//
// It reads the files git tracks or would add, skipping comments, documents, test vectors, fixtures,
// data and lock files. It looks for names only: an import renamed to something else, an algorithm
// chosen by number (COSE -7) or at run time, and a use inside a library this code calls are beyond it.
// Review finds those.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { basename, dirname, extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ALGORITHMS = {
  'P-256': /(?<![A-Za-z])[Pp][-_]?256(?!\d)|(?<=[a-z0-9]|EC|DH|SA)P256(?!\d)|[Nn]istp256|secp256r1|prime256v1|(?<![A-Za-z])ES256(?!\d)|ECSECPrimeRandom/,
  Ed25519: /ed[-_]?25519|eddsa/i,
  X25519: /x[-_]?25519|curve25519|cv25519/i,
  RSA: /(?<![A-Za-z])(?:rsa|Rsa|RSA)(?![a-z])|(?<=[A-Za-z0-9])(?:Rsa|RSA)(?![a-z])|rsassa|rsaes|(?<![A-Za-z])[RP]S(?:256|384|512)(?!\d)/,
  ristretto255: /ristretto/i,
};

const SLASH = ['.rs', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.dart', '.kt', '.kts', '.java', '.swift', '.m', '.mm', '.c', '.h', '.cc', '.cpp', '.gradle'];
const HASH = ['.py', '.sh', '.toml', '.yml', '.yaml', '.conf'];
const NESTED = ['.rs', '.dart', '.kt', '.kts', '.swift'];
const SCRIPT = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];

const SKIPPED = [
  /(^|\/)(docs|test-vectors|fixtures|testdata|supply-chain|node_modules|LICENSES|licenses)\//,
  /(^|\/)(package-lock\.json|deny\.toml|about\.toml|audit\.toml|osv-scanner\.toml|verification-metadata\.xml)$/,
  /(^|\/)check[-_]classical[-_]crypto(\.test)?\.mjs$/,
];

function kind(path) {
  const name = basename(path);
  if (name === 'package.json') return 'plain';
  if (/^(Dockerfile|Containerfile)/.test(name)) return 'hash';
  const extension = extname(name);
  if (SLASH.includes(extension)) return 'slash';
  if (HASH.includes(extension)) return 'hash';
  if (extension === '.xml') return 'xml';
  return null;
}

/** `text` without its `//` and block comments. Strings are kept: they name algorithms too. */
function withoutSlashComments(text, extension) {
  const nested = NESTED.includes(extension);
  const script = SCRIPT.includes(extension);
  let out = '';
  let i = 0;
  /** Copies up to and with `end`; `stop` also ends a string at a line's end. */
  const string = (end, { escapes = true, stop = true } = {}) => {
    while (i < text.length) {
      if (escapes && text[i] === '\\') {
        out += text.slice(i, i + 2);
        i += 2;
      } else if (text.startsWith(end, i)) {
        out += end;
        i += end.length;
        return;
      } else if (stop && text[i] === '\n') {
        return;
      } else {
        out += text[i++];
      }
    }
  };
  while (i < text.length) {
    const two = text.slice(i, i + 2);
    const three = text.slice(i, i + 3);
    const c = text[i];
    if (two === '//') {
      while (i < text.length && text[i] !== '\n') i++;
    } else if (two === '/*') {
      let depth = 1;
      i += 2;
      while (i < text.length && depth > 0) {
        if (text.startsWith('*/', i)) {
          depth--;
          i += 2;
        } else if (nested && text.startsWith('/*', i)) {
          depth++;
          i += 2;
        } else {
          if (text[i] === '\n') out += '\n';
          i++;
        }
      }
    } else if (script && c === '\\') {
      // Only in a regular expression, whose `\/` must not start a comment
      out += two;
      i += 2;
    } else if (extension === '.rs' && /^b?r#*"/.test(text.slice(i, i + 12)) && !/\w/.test(text[i - 1] ?? '')) {
      const open = /^b?r(#*)"/.exec(text.slice(i))[0];
      out += open;
      i += open.length;
      string(`"${open.replace(/[^#]/g, '')}`, { escapes: false, stop: false });
    } else if (extension === '.rs' && c === "'") {
      // A character, or else a lifetime
      const character = /^'(\\[^\n']+|[^\\\n'])'/.exec(text.slice(i, i + 16));
      out += character ? character[0] : c;
      i += character ? character[0].length : 1;
    } else if (three === '"""' || (three === "'''" && extension === '.dart')) {
      out += three;
      i += 3;
      string(three, { stop: false });
    } else if (c === '"' || c === "'" || (c === '`' && script)) {
      const raw = extension === '.dart' && text[i - 1] === 'r' && !/\w/.test(text[i - 2] ?? '');
      out += c;
      i++;
      string(c, { escapes: !raw, stop: c !== '`' });
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

const withoutHashComments = (text) =>
  text
    .split('\n')
    .map((line) => line.replace(/^((?:"(?:\\.|[^"\\])*"|'[^']*'|[^"'#]|(?<=\S)#)*)(?<!\S)#.*$/, '$1'))
    .join('\n');

/** The algorithms the code of `path` names. */
export function algorithmsIn(path, text) {
  const how = kind(path);
  if (how === null) return [];
  let code = text;
  if (how === 'slash') code = withoutSlashComments(text, extname(path));
  else if (how === 'hash') code = withoutHashComments(text);
  else if (how === 'xml') code = text.replace(/<!--[\s\S]*?-->/g, '');
  return Object.keys(ALGORITHMS).filter((name) => ALGORITHMS[name].test(code));
}

const covers = (name, path) => {
  if (name.startsWith('*')) return path.endsWith(name.slice(1));
  return name.endsWith('/') ? path.startsWith(name) : path === name;
};

/** The entries of the list: `[path, reason]`, with a path or a reason missing refused. */
function entries(list) {
  return readFileSync(list, 'utf8')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#'))
    .map((line) => {
      const [, path, reason] = /^(\S+)\s+(.*)$/.exec(line) ?? [];
      if (!path) throw new Error(`No reason in the list's line: ${line}`);
      return [path, reason];
    });
}

function main(root, list) {
  const listed = entries(list);
  const files = execFileSync('git', ['-C', root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  })
    .split('\0')
    .filter((path) => path !== '' && kind(path) !== null && !SKIPPED.some((skip) => skip.test(path)))
    .filter((path) => existsSync(join(root, path)));
  const used = new Set();
  const found = [];
  for (const path of files) {
    const algorithms = algorithmsIn(path, readFileSync(join(root, path), 'utf8'));
    if (algorithms.length === 0) continue;
    const matching = listed.filter(([name]) => covers(name, path));
    for (const [name] of matching) used.add(name);
    if (matching.length === 0) found.push(`${path}: ${algorithms.join(', ')}`);
  }
  // Said, not failed: a change that removes a use should not be held up by the list
  for (const [name] of listed) if (!used.has(name)) console.log(`note: nothing to list any more: ${name}`);
  if (found.length === 0) return 0;
  console.error(`These files use older public-key cryptography and are not in ${basename(list)}:`);
  for (const line of found) console.error(`  ${line}`);
  console.error('Use a post-quantum algorithm beside it or instead, then add the file and its reason to the list.');
  return 1;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const here = dirname(fileURLToPath(import.meta.url));
  const [root = join(here, '..', '..'), list = join(here, 'classical-crypto.txt')] = process.argv.slice(2);
  process.exit(main(root, list));
}
