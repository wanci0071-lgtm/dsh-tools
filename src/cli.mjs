import { existsSync, copyFileSync, writeFileSync, chmodSync, statSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadConfig } from './config.mjs'
import { scan } from './scan.mjs'
import { renderReport, toJson } from './report.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const PKG_ROOT = resolve(HERE, '..')

const HELP = `publish-guard — stop secrets and personal identifiers before they reach a repo

Usage
  publish-guard scan [path] [options]     scan files (default: current directory)
  publish-guard init                      create guard.config.json from the example
  publish-guard install-hook              install a pre-commit hook in the current repo
  publish-guard version
  publish-guard help

Scan options
  --staged            only files staged in git (used by the pre-commit hook)
  --history           also scan git history (slower, catches old commits)
  --config <file>     explicit config path (default: ./guard.config.json)
  --fail-on <level>   any (default) or high — override the config for this run
  --no-gitleaks       skip the gitleaks pass
  --json              machine-readable output
  --quiet             findings only

Exit codes
  0 clean · 1 findings · 2 error

Note
  guard.config.json holds YOUR identifiers, so it is gitignored on purpose.
  Everything shipped in this package is generic.`

export async function runCli(argv) {
  const [cmd, ...rest] = argv
  const positional = []
  const flags = new Set()
  let configPath = null
  let failOn = null
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]
    if (a === '--config') {
      configPath = rest[++i]
    } else if (a === '--fail-on') {
      failOn = rest[++i]
    } else if (a.startsWith('--')) {
      flags.add(a)
    } else {
      positional.push(a)
    }
  }

  switch (cmd) {
    case 'version':
    case '--version':
    case '-v':
      console.log(`publish-guard 0.1.0`)
      return 0
    case 'help':
    case '--help':
    case '-h':
    case undefined:
      console.log(HELP)
      return 0
    case 'init':
      return init()
    case 'install-hook':
      return installHook()
    case 'scan':
      return doScan({ positional, flags, configPath, failOn })
    default:
      console.error(`unknown command: ${cmd}\n`)
      console.log(HELP)
      return 2
  }
}

function init() {
  const from = join(PKG_ROOT, 'guard.config.example.json')
  const to = resolve(process.cwd(), 'guard.config.json')
  if (existsSync(to)) {
    console.log('guard.config.json already exists — not overwriting')
    return 0
  }
  copyFileSync(from, to)
  console.log(`created ${to}\n\nNext:\n  1. open it and replace the placeholders with YOUR identifiers\n  2. it is already gitignored by this package's template\n  3. run: publish-guard scan`)
  return 0
}

function gitRoot() {
  const res = spawnSync('git', ['rev-parse', '--show-toplevel'], { encoding: 'utf8' })
  if (res.status !== 0) return null
  return (res.stdout || '').trim()
}

function installHook() {
  const root = gitRoot()
  if (!root) {
    console.error('not inside a git repository')
    return 2
  }
  const entry = join(PKG_ROOT, 'bin', 'publish-guard.mjs').replace(/\\/g, '/')
  const hookPath = join(root, '.git', 'hooks', 'pre-commit')
  const script = `#!/bin/sh
# installed by publish-guard — blocks secrets and personal identifiers
node "${entry}" scan --staged || {
  echo ""
  echo "publish-guard blocked this commit. Fix the findings above, or rerun with:"
  echo "  git commit --no-verify"
  exit 1
}
`
  writeFileSync(hookPath, script, 'utf8')
  try {
    chmodSync(hookPath, 0o755)
  } catch {
    /* windows */
  }
  console.log(`installed pre-commit hook: ${hookPath}`)
  return 0
}

async function doScan({ positional, flags, configPath, failOn }) {
  const target = positional[0] || '.'
  // Config belongs to the scanned tree, not to wherever the shell happens to be.
  const targetAbs = resolve(process.cwd(), target)
  let configRoot = process.cwd()
  try {
    configRoot = statSync(targetAbs).isDirectory() ? targetAbs : dirname(targetAbs)
  } catch {
    /* target may not exist yet — fall back to cwd */
  }
  const { config, path } = loadConfig([configRoot, process.cwd()], configPath ? resolve(configPath) : null)

  const result = scan({
    config,
    target,
    staged: flags.has('--staged'),
    history: flags.has('--history'),
    gitleaksEnabled: !flags.has('--no-gitleaks'),
  })

  if (flags.has('--json')) {
    console.log(toJson(result))
  } else {
    renderReport({ ...result, configPath: path }, { quiet: flags.has('--quiet') })
  }

  const blockingPolicy = failOn === 'high' || failOn === 'any' ? failOn : config.failOn
  const blocking =
    blockingPolicy === 'high'
      ? result.findings.some((f) => f.severity === 'high')
      : result.findings.length > 0
  return blocking ? 1 : 0
}
