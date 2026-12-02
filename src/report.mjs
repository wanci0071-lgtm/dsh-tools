const C = {
  reset: '\x1b[0m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  blue: '\x1b[36m',
  green: '\x1b[32m',
  bold: '\x1b[1m',
}

const useColor = process.stdout.isTTY && !process.env.NO_COLOR
const paint = (code, s) => (useColor ? `${code}${s}${C.reset}` : s)

const SEV_COLOR = { high: C.red, medium: C.yellow, low: C.blue }

export function renderReport({ findings, scanned, gitleaks, configPath }, { quiet = false } = {}) {
  const counts = { high: 0, medium: 0, low: 0 }
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1

  if (!quiet) {
    const gl = gitleaks?.available
      ? paint(C.dim, `gitleaks ${gitleaks.version}`)
      : paint(C.yellow, 'gitleaks not found (secret scan skipped)')
    console.log(`${paint(C.bold, 'publish-guard')}  files=${scanned}  ${gl}`)
    if (configPath) console.log(paint(C.dim, `config: ${configPath}`))
    console.log('')
  }

  if (!findings.length) {
    if (!quiet) console.log(paint(C.green, '✓ clean — nothing that identifies you or leaks a credential'))
    return { ok: true, counts }
  }

  let current = null
  for (const f of findings) {
    if (f.file !== current) {
      current = f.file
      console.log(paint(C.bold, f.file))
    }
    const sev = paint(SEV_COLOR[f.severity] ?? C.reset, f.severity.padEnd(6))
    const loc = paint(C.dim, `:${f.line}`)
    console.log(`  ${sev} ${loc.padEnd(8)} ${f.rule}  ${paint(C.dim, f.masked ?? '')}`)
    if (!quiet && f.description) console.log(`         ${paint(C.dim, f.description)}`)
  }

  console.log('')
  console.log(
    `  ${paint(C.red, `${counts.high} high`)} · ${paint(C.yellow, `${counts.medium} medium`)} · ${paint(C.blue, `${counts.low} low`)}`,
  )
  return { ok: false, counts }
}

export function toJson(result) {
  return JSON.stringify(
    {
      findings: result.findings.map((f) => ({ ...f, match: f.masked ?? '[redacted]' })),
      counts: result.findings.reduce((acc, f) => ({ ...acc, [f.severity]: (acc[f.severity] ?? 0) + 1 }), {}),
      scanned: result.scanned,
      gitleaks: result.gitleaks,
    },
    null,
    2,
  )
}
