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

/**
 * Always ignored, whatever the config says: these files exist precisely to hold
 * your identifiers, so scanning them would only produce noise.
 */
const MANDATORY_IGNORES = ['guard.config.json', 'guard.config.local.json', '*local.json']

export function loadConfig(cwdOrDirs = process.cwd(), explicitPath = null) {
  const dirs = Array.isArray(cwdOrDirs) ? cwdOrDirs : [cwdOrDirs]
  const candidates = [
    explicitPath,
    ...dirs.flatMap((dir) => [resolve(dir, 'guard.config.json'), resolve(dir, 'guard.config.local.json')]),
  ].filter(Boolean)

  for (const path of candidates) {
    if (!existsSync(path)) continue
    let parsed
    try {
      // Windows editors (and PowerShell's Set-Content) love to prepend a BOM.
      const raw = readFileSync(path, 'utf8').replace(/^\uFEFF/, '')
      parsed = JSON.parse(raw)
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
    ignorePaths: [...new Set([...MANDATORY_IGNORES, ...DEFAULTS.ignorePaths, ...arr(raw.ignorePaths)])],
    maxFileBytes: Number(raw.maxFileBytes) > 0 ? Number(raw.maxFileBytes) : DEFAULTS.maxFileBytes,
    respectGitignore: raw.respectGitignore !== false,
    gitleaks,
    failOn: raw.failOn === 'high' ? 'high' : DEFAULTS.failOn,
  }
}

function arr(value) {
  return Array.isArray(value) ? value : []
}
