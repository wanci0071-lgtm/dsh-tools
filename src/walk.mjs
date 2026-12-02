import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'

const BINARY_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tif', '.tiff',
  '.pdf', '.zip', '.gz', '.7z', '.rar', '.xz', '.bz2', '.tar',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.class', '.jar', '.wasm',
  '.mp3', '.mp4', '.mov', '.avi', '.mkv', '.wav', '.flac', '.ogg',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.db', '.sqlite', '.sqlite3', '.lock',
])

export function toPosix(p) {
  return p.split(sep).join('/')
}

export function globToRegExp(pattern) {
  const posix = pattern.replace(/\\/g, '/').replace(/^\.\//, '')
  let out = ''
  for (let i = 0; i < posix.length; i++) {
    const c = posix[i]
    if (c === '*') {
      if (posix[i + 1] === '*') {
        out += '.*'
        i++
        if (posix[i + 1] === '/') i++
      } else {
        out += '[^/]*'
      }
    } else if (c === '?') {
      out += '[^/]'
    } else if ('\\^$.|+()[]{}'.includes(c)) {
      out += `\\${c}`
    } else {
      out += c
    }
  }
  return new RegExp(`^${out}$`)
}

export function makeMatcher(patterns) {
  const regs = patterns.map(globToRegExp)
  return (rel) => regs.some((re) => re.test(toPosix(rel)))
}

export function isBinary(buf) {
  const n = Math.min(buf.length, 8192)
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true
  return false
}

export function walk(root, { ignore, maxFileBytes }) {
  const files = []
  const stack = [resolve(root)]
  while (stack.length) {
    const dir = stack.pop()
    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch {
      continue
    }
    for (const ent of entries) {
      const abs = join(dir, ent.name)
      const rel = toPosix(relative(resolve(root), abs))
      if (ignore(rel)) continue
      if (ent.isDirectory()) {
        stack.push(abs)
        continue
      }
      if (!ent.isFile()) continue
      const ext = ent.name.slice(ent.name.lastIndexOf('.')).toLowerCase()
      if (BINARY_EXT.has(ext)) continue
      let size = 0
      try {
        size = statSync(abs).size
      } catch {
        continue
      }
      if (size === 0 || size > maxFileBytes) continue
      files.push({ abs, rel })
    }
  }
  return files
}

export function readCandidate(abs) {
  const buf = readFileSync(abs)
  if (isBinary(buf)) return null
  return buf.toString('utf8')
}
