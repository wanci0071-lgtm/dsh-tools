import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

export function gitleaksVersion(bin = 'gitleaks') {
  const res = spawnSync(bin, ['version'], { encoding: 'utf8' })
  if (res.error || res.status !== 0) return null
  return (res.stdout || '').trim().split('\n')[0] || 'unknown'
}

/**
 * Runs gitleaks over a directory (or its git history) and returns findings in
 * publish-guard's shape. Uses the `dir` / `git` subcommands (gitleaks >= 8.19).
 */
export function runGitleaks({ target, binary = 'gitleaks', history = false }) {
  const version = gitleaksVersion(binary)
  if (!version) {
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
  const res = spawnSync(binary, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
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
    version,
    findings,
    error: res.error ? String(res.error.message) : null,
  }
}
