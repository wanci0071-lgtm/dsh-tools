import { spawnSync } from 'node:child_process'
import { relative, resolve } from 'node:path'
import { RULES, mask } from './rules.mjs'
import { makeMatcher, walk, readCandidate, toPosix } from './walk.mjs'
import { runGitleaks, resolveGitleaks, gitleaksVersion } from './gitleaks.mjs'

const SEVERITY_RANK = { low: 1, medium: 2, high: 3 }

export function scanGitStaged(cwd) {
  const res = spawnSync(
    'git',
    ['diff', '--cached', '--name-only', '--diff-filter=ACM', '-z'],
    { cwd, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 },
  )
  if (res.status !== 0) return null
  return (res.stdout || '')
    .split('\0')
    .filter(Boolean)
    .map((rel) => toPosix(rel))
}

export function makeLiteralMatcher(terms) {
  const compiled = terms
    .filter((t) => typeof t === 'string' && t.length > 1)
    .map((term) => {
      const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      return { term, re: new RegExp(escaped, 'gi') }
    })
  if (!compiled.length) return () => []
  return (line) => {
    const hits = []
    for (const { term, re } of compiled) {
      re.lastIndex = 0
      const m = re.exec(line)
      if (m) hits.push({ term, match: m[0], index: m.index })
    }
    return hits
  }
}

export function scanText(rel, text, { literals }) {
  const findings = []
  const lines = text.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (!line || line.length > 4000) continue

    for (const rule of RULES) {
      rule.re.lastIndex = 0
      let m
      while ((m = rule.re.exec(line)) !== null) {
        const raw = m[1] ?? m[0]
        if (rule.filter && !rule.filter(raw)) continue
        findings.push({
          source: 'publish-guard',
          severity: rule.severity,
          rule: rule.id,
          description: rule.description,
          file: rel,
          line: i + 1,
          match: raw,
          masked: mask(raw),
        })
        if (!rule.re.global) break
      }
    }

    for (const hit of literals(line)) {
      findings.push({
        source: 'publish-guard',
        severity: 'high',
        rule: 'local-literal',
        description: 'Your configured personal identifier',
        file: rel,
        line: i + 1,
        match: hit.match,
        masked: mask(hit.match),
      })
    }
  }
  return findings
}

/**
 * Drops files that git already ignores. A build artifact or a local .env is
 * not "about to be published", so flagging it only trains people to ignore the
 * tool. `git check-ignore` answers for the whole batch in one call.
 */
export function filterGitIgnored(root, files) {
  if (!files.length) return files
  const res = spawnSync('git', ['-C', root, 'check-ignore', '--stdin', '-z'], {
    input: files.map((f) => f.rel).join('\0'),
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    windowsHide: true,
  })
  if (res.error || (res.status !== 0 && res.status !== 1)) return files
  const ignored = new Set((res.stdout || '').split('\0').filter(Boolean))
  if (!ignored.size) return files
  return files.filter((f) => !ignored.has(f.rel))
}

export function scan({ cwd = process.cwd(), config, target = '.', staged = false, history = false, gitleaksEnabled = true }) {
  const isIgnored = makeMatcher(config.ignorePaths)
  const isAllowed = makeMatcher(config.allow)
  const literals = makeLiteralMatcher(config.literalTerms)
  const root = resolve(cwd, target)

  let files
  if (staged) {
    // `git diff --cached` must run inside the scanned tree, not in whatever
    // directory the caller happens to sit in (an agent host, another repo…).
    const stagedList = scanGitStaged(root) ?? []
    files = stagedList
      .filter((rel) => !isIgnored(rel) && !isAllowed(rel))
      .map((rel) => ({ abs: resolve(root, rel), rel }))
  } else {
    files = walk(root, { ignore: (rel) => isIgnored(rel) || isAllowed(rel), maxFileBytes: config.maxFileBytes })
    if (config.respectGitignore !== false) files = filterGitIgnored(root, files)
  }

  const findings = []
  for (const f of files) {
    let text
    try {
      text = readCandidate(f.abs)
    } catch {
      continue
    }
    if (text == null) continue
    findings.push(...scanText(f.rel, text, { literals }))
  }

  let gitleaks = { available: false, version: null }
  if (gitleaksEnabled && config.gitleaks.enabled) {
    if (staged) {
      // Nothing staged means nothing to scan — but say whether gitleaks exists,
      // otherwise "not installed" is reported for a run that simply had no input.
      const bin = resolveGitleaks(config.gitleaks.binary)
      gitleaks = { available: Boolean(bin), version: bin ? gitleaksVersion(bin) : null }
      for (const f of files) {
        const r = runGitleaks({ target: f.abs, binary: config.gitleaks.binary })
        gitleaks = { available: r.available, version: r.version }
        for (const g of r.findings) findings.push({ ...g, file: f.rel })
      }
    } else {
      const r = runGitleaks({ target: root, binary: config.gitleaks.binary, history })
      gitleaks = { available: r.available, version: r.version }
      const relOf = (p) => {
        const abs = resolve(p)
        return abs.startsWith(root) ? toPosix(relative(root, abs)) : p
      }
      for (const g of r.findings) findings.push({ ...g, file: relOf(g.file) })
    }
  }

  return { findings: dedupe(findings), scanned: files.length, gitleaks }
}

function dedupe(findings) {
  const seen = new Set()
  const out = []
  for (const f of findings) {
    const key = `${f.file}:${f.line}:${f.rule}:${f.match}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push(f)
  }
  return out.sort((a, b) => {
    const d = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0)
    if (d) return d
    if (a.file !== b.file) return a.file < b.file ? -1 : 1
    return a.line - b.line
  })
}
