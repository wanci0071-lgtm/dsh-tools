import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'

const DEFAULTS = {
  literalTerms: [],
  allow: [],
  ignorePaths: ['.git/**', 'node_modules/**'],
  maxFileBytes: 1024 * 1024,
  gitleaks: { enabled: true, binary: 'gitleaks', scanHistory: false },
  failOn: 'any',
}

export function loadConfig(cwd = process.cwd(), explicitPath = null) {
  const candidates = [
    explicitPath,
    resolve(cwd, 'guard.config.json'),
    resolve(cwd, 'guard.config.local.json'),
  ].filter(Boolean)

  for (const path of candidates) {
    if (!existsSync(path)) continue
    let parsed
    try {
      parsed = JSON.parse(readFileSync(path, 'utf8'))
    } catch (err) {
      throw new Error(`cannot parse config ${path}: ${err.message}`)
    }
    return { path, config: normalize(parsed) }
  }
  return { path: null, config: normalize({}) }
}

function normalize(raw) {
  const gitleaks = { ...DEFAULTS.gitleaks, ...(raw.gitleaks ?? {}) }
  return {
    literalTerms: arr(raw.literalTerms).filter((t) => typeof t === 'string' && t.length > 1),
    allow: arr(raw.allow),
    ignorePaths: arr(raw.ignorePaths).length ? arr(raw.ignorePaths) : DEFAULTS.ignorePaths,
    maxFileBytes: Number(raw.maxFileBytes) > 0 ? Number(raw.maxFileBytes) : DEFAULTS.maxFileBytes,
    gitleaks,
    failOn: raw.failOn === 'high' ? 'high' : DEFAULTS.failOn,
  }
}

function arr(value) {
  return Array.isArray(value) ? value : []
}
