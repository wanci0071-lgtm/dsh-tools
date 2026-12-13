import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { scanText, makeLiteralMatcher, scan } from '../src/scan.mjs'
import { loadConfig } from '../src/config.mjs'

// Sample identifiers live in fixtures/ so this test file holds no PII-shaped
// literals of its own — the scanner is applied to this very repository in CI.
const SAMPLES = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'samples.json'), 'utf8'))

const literals = (terms) => makeLiteralMatcher(terms)
const find = (text, terms = []) => scanText('t.txt', text, { literals: literals(terms) })
const rules = (text, terms) => find(text, terms).map((f) => f.rule)

test('flags a windows user-profile path', () => {
  assert.ok(rules(`ini = ${SAMPLES.windowsPath}`).includes('windows-user-path'))
})

test('flags an email address', () => {
  assert.ok(rules(`contact: ${SAMPLES.email}`).includes('email-address'))
})

test('flags a private ip', () => {
  assert.ok(rules(`lan = ${SAMPLES.privateIp}`).includes('private-ip'))
})

test('flags a hard-coded public ip', () => {
  assert.ok(rules(`exit = ${SAMPLES.publicIp}`).includes('public-ip-literal'))
})

test('does not flag loopback as a public ip', () => {
  assert.ok(!rules('host = 127.0.0.1').includes('public-ip-literal'))
})

test('flags configured literal terms case-insensitively', () => {
  const found = find(`machine ${SAMPLES.hostname} joined`, [SAMPLES.hostname.toLowerCase()])
  assert.equal(found.length, 1)
  assert.equal(found[0].rule, 'local-literal')
})

test('masks the matched value', () => {
  const found = find(`lan = ${SAMPLES.privateIp}`)
  assert.ok(found[0].masked.includes('*'))
  assert.ok(!found[0].masked.includes(SAMPLES.privateIp))
})

test('reports nothing for clean text', () => {
  assert.deepEqual(find('const answer = 42'), [])
})

test('scan walks a directory and honours ignorePaths', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pg-'))
  try {
    writeFileSync(join(dir, 'leak.txt'), `host = ${SAMPLES.hostname}\n`, 'utf8')
    writeFileSync(join(dir, 'fine.txt'), 'const answer = 42\n', 'utf8')
    const base = {
      literalTerms: [SAMPLES.hostname.toLowerCase()],
      allow: [],
      ignorePaths: [],
      maxFileBytes: 1024 * 1024,
      gitleaks: { enabled: false },
      failOn: 'any',
    }
    const hit = scan({ cwd: dir, config: base })
    assert.equal(hit.findings.length, 1)
    assert.equal(hit.findings[0].file, 'leak.txt')

    const ignored = scan({ cwd: dir, config: { ...base, ignorePaths: ['leak.txt'] } })
    assert.equal(ignored.findings.length, 0)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('loads a config written with a BOM', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pg-cfg-'))
  try {
    writeFileSync(join(dir, 'guard.config.json'), `\uFEFF${JSON.stringify({ literalTerms: ['needle-term'] })}`, 'utf8')
    const { config, path } = loadConfig(dir)
    assert.ok(path)
    assert.deepEqual(config.literalTerms, ['needle-term'])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('always ignores the local config file', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pg-ign-'))
  try {
    writeFileSync(join(dir, 'guard.config.json'), '{"literalTerms":["needle"]}', 'utf8')
    const { config } = loadConfig(dir)
    assert.ok(config.ignorePaths.includes('guard.config.json'))
    const res = scan({ cwd: dir, config })
    assert.equal(res.findings.length, 0)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('skips files that git already ignores', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pg-git-'))
  const git = (...args) => spawnSync('git', args, { cwd: dir, encoding: 'utf8' })
  try {
    git('init', '-q')
    writeFileSync(join(dir, '.gitignore'), 'ignored.txt\n', 'utf8')
    writeFileSync(join(dir, 'ignored.txt'), `host = ${SAMPLES.hostname}\n`, 'utf8')
    writeFileSync(join(dir, 'tracked.txt'), `host = ${SAMPLES.hostname}\n`, 'utf8')
    const config = {
      literalTerms: [SAMPLES.hostname.toLowerCase()],
      allow: [],
      ignorePaths: [],
      maxFileBytes: 1024 * 1024,
      respectGitignore: true,
      gitleaks: { enabled: false },
      failOn: 'any',
    }
    const res = scan({ cwd: dir, config })
    assert.deepEqual(res.findings.map((f) => f.file), ['tracked.txt'])

    const withoutGitignore = scan({ cwd: dir, config: { ...config, respectGitignore: false } })
    assert.equal(withoutGitignore.findings.length, 2)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
