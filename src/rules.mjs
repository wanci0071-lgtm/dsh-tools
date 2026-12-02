/**
 * Identity / privacy rules. These complement gitleaks: gitleaks finds
 * credentials, these find things that identify *you*.
 *
 * severity: "high" = blocks a public push, "medium" = blocks a public push
 * unless the path is allowlisted.
 */
export const RULES = [
  {
    id: 'email-address',
    severity: 'medium',
    description: 'Email address',
    re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g,
  },
  {
    id: 'windows-user-path',
    severity: 'high',
    description: 'Absolute Windows path under a user profile (leaks your account name)',
    re: /[A-Za-z]:\\{1,2}Users\\{1,2}[^\\\s"'<>|:]+/g,
  },
  {
    id: 'unix-home-path',
    severity: 'medium',
    description: 'Absolute path under a home directory (leaks your account name)',
    re: /(?:^|[\s"'(])\/(?:home|Users)\/[A-Za-z0-9._-]+/g,
  },
  {
    id: 'private-ip',
    severity: 'low',
    description: 'Private / LAN IP address',
    re: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g,
  },
  {
    id: 'public-ip-literal',
    severity: 'low',
    description: 'Hard-coded public IP address',
    re: /\b(?:[1-9]\d?|1\d{2}|2[0-4]\d|25[0-5])(?:\.(?:[1-9]?\d|1\d{2}|2[0-4]\d|25[0-5])){3}\b/g,
    filter: (m) =>
      !/^127\./.test(m) &&
      !/^0\./.test(m) &&
      !/^255\./.test(m) &&
      !/^(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\./.test(m),
  },
  {
    id: 'cn-id-number',
    severity: 'high',
    description: 'Chinese resident ID number',
    re: /\b\d{17}[\dXx]\b/g,
  },
  {
    id: 'cn-mobile-number',
    severity: 'medium',
    description: 'Chinese mobile number',
    re: /(?<!\d)1[3-9]\d{9}(?!\d)/g,
  },
  {
    id: 'secret-assignment',
    severity: 'high',
    description: 'Probable credential assignment',
    re: /\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret)\b\s*[:=]\s*["']?([A-Za-z0-9_\-./+=]{12,})/gi,
  },
  {
    id: 'private-key-block',
    severity: 'high',
    description: 'PEM private key block',
    re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,
  },
]

export function mask(value) {
  const s = String(value)
  if (s.length <= 6) return '*'.repeat(s.length)
  const head = s.slice(0, 3)
  const tail = s.slice(-2)
  return `${head}${'*'.repeat(Math.min(8, s.length - 5))}${tail}`
}
