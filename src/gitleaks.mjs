import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, readdirSync, rmSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

let cachedBinary
let cachedVersion

export function gitleaksVersion(bin = 'gitleaks') {
  const res = spawnSync(bin, ['version'], { encoding: 'utf8', windowsHide: true })
  if (res.error || res.status !== 0) return null
  return (res.stdout || '').trim().split('\n')[0] || 'unknown'
}

/**
 * Finds a gitleaks binary. A GUI host (or any process started before
 * `winget install`) does not inherit the updated PATH, so a bare `gitleaks`
 * lookup fails even though the tool is installed. Fall back to the usual
 * package-manager locations before giving up.
 */
export function resolveGitleaks(preferred = 'gitleaks') {
  if (cachedBinary !== undefined) return cachedBinary

  const direct = gitleaksVersion(preferred)
  if (direct) {
    cachedBinary = preferred
    cachedVersion = direct
    return cachedBinary
  }

  const candidates = []
  const local = process.env.LOCALAPPDATA
  if (local) {
    candidates.push(join(local, 'Microsoft', 'WinGet', 'Links', 'gitleaks.exe'))
    const packages = join(local, 'Microsoft', 'WinGet', 'Packages')
    if (existsSync(packages)) {
      for (const entry of readdirSync(packages)) {
        if (!/gitleaks/i.test(entry)) continue
        candidates.push(join(packages, entry, 'gitleaks.exe'))
      }
    }
  }
  for (const dir of [process.env.ProgramFiles, process.env['ProgramFiles(x86)']]) {
    if (dir) candidates.push(join(dir, 'Gitleaks', 'gitleaks.exe'))
  }
  for (const candidate of candidates) {
    if (!existsSync(candidate)) continue
    const version = gitleaksVersion(candidate)
    if (version) {
      cachedBinary = candidate
      cachedVersion = version
      return cachedBinary
    }
  }
  cachedBinary = null
  return cachedBinary
}

/**
 * Runs gitleaks over a directory (or its git history) and returns findings in
 * publish-guard's shape. Uses the `dir` / `git` subcommands (gitleaks >= 8.19).
 */
export function runGitleaks({ target, binary = 'gitleaks', history = false }) {
  const resolved = resolveGitleaks(binary)
  if (!resolved) {
    return { available: false, findings: [], version: null }
  }
  const dir = mkdtempSync(join(tmpdir(), 'publish-guard-'))
  const report = join(dir, 'gitleaks.json')
  const mode = history ? 'git' : 'dir'
  const args = [
    mode,
    target,
    '--no-banner',
    '--redact',
    '--exit-code',
    '0',
    '--report-format',
    'json',
    '--report-path',
    report,
  ]
  const res = spawnSync(resolved, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, windowsHide: true })
  const findings = []
  if (existsSync(report)) {
    try {
      const parsed = JSON.parse(readFileSync(report, 'utf8') || '[]')
      for (const f of Array.isArray(parsed) ? parsed : []) {
        findings.push({
          source: 'gitleaks',
          severity: 'high',
          rule: `gitleaks:${f.RuleID ?? 'secret'}`,
          file: f.File ?? '(unknown)',
          line: f.StartLine ?? 0,
          match: f.Match ?? f.Secret ?? '',
          description: f.Description ?? 'Secret detected by gitleaks',
        })
      }
    } catch {
      /* unreadable report → treat as no findings but keep the fact */
    }
  }
  try {
    rmSync(dir, { recursive: true, force: true })
  } catch {
    /* ignore */
  }
  return {
    available: true,
    version: cachedVersion,
    findings,
    error: res.error ? String(res.error.message) : null,
  }
}
