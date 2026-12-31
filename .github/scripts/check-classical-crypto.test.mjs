// The check of older public-key cryptography, on a repository made here.
//   node --test .github/scripts/check-classical-crypto.test.mjs
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { it } from 'node:test'
import { fileURLToPath } from 'node:url'

const script = fileURLToPath(new URL('./check-classical-crypto.mjs', import.meta.url))

/** The script's result on a repository holding `files`, with `list` as its list. */
function check(files, list = '') {
  const root = mkdtempSync(join(tmpdir(), 'classical-crypto-'))
  try {
    execFileSync('git', ['init', '--quiet', root])
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, path)), { recursive: true })
      writeFileSync(join(root, path), text)
    }
    writeFileSync(join(root, 'list.txt'), list)
    return spawnSync(process.execPath, [script, root, join(root, 'list.txt')], { encoding: 'utf8' })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

it('fails a new use and names its file and algorithm', () => {
  for (const [path, text, algorithm] of [
    ['src/a.ts', "const curve = { namedCurve: 'P-256' }\n", 'P-256'],
    ['src/b.rs', 'use ed25519_dalek::SigningKey;\n', 'Ed25519'],
    ['lib/c.dart', 'final x = X25519();\n', 'X25519'],
    ['app/D.kt', 'val a = KeyProperties.KEY_ALGORITHM_RSA\n', 'RSA'],
    ['Cargo.toml', 'voprf = { features = ["ristretto255"] }\n', 'ristretto255'],
  ]) {
    const result = check({ [path]: text })
    assert.equal(result.status, 1, `${path}: ${result.stdout}${result.stderr}`)
    assert.ok(result.stderr.includes(`${path}: ${algorithm}`), result.stderr)
  }
})

it('passes a listed use', () => {
  const files = { 'src/a.ts': "import 'ed25519'\n", 'tests/b.rs': 'use p256::SecretKey;\n', 'src/c.test.ts': "'RSA'\n" }
  const list = '# comment\nsrc/a.ts  Partner: ML-DSA-87.\ntests/  Tests.\n*.test.ts  Tests.\n'
  const result = check(files, list)
  assert.equal(result.status, 0, result.stdout + result.stderr)
})

it('passes comments, documents, vectors and lock files', () => {
  const result = check({
    'src/a.rs': '// Ed25519\n/* X25519 /* nested RSA */ P-256 */\nlet u = "https://example.org"; // ristretto255\n',
    'src/b.py': '# Ed25519\nx = 1  # RSA\n',
    'src/c.dart': "const a = 'it\\'s'; // X25519\nfinal traversal = conversation;\nfinal h = sha256;\n",
    'docs/d.ts': "'Ed25519'\n",
    'test-vectors/e.py': "'Ed25519'\n",
    'Cargo.lock': 'name = "ed25519-dalek"\n',
    'README.md': 'Ed25519\n',
  })
  assert.equal(result.status, 0, result.stdout + result.stderr)
})

it('does not take a comment mark inside a string for a comment', () => {
  const result = check({ 'src/a.ts': "const u = 'https://example.org'; const a = 'Ed25519'\n" })
  assert.equal(result.status, 1, result.stdout + result.stderr)
})

it('refuses an entry without a reason', () => {
  const result = check({ 'src/a.ts': "'Ed25519'\n" }, 'src/a.ts\n')
  assert.notEqual(result.status, 0)
  assert.match(result.stderr, /No reason/)
})
