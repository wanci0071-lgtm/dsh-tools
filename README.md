# publish-guard

**Stop secrets and personal identifiers before they reach a public repo.**

> 中文说明 → [README.zh-CN.md](README.zh-CN.md)

One leaky commit is enough: a developer publishes a sample project, forgets an API key
in a config file, and strangers are billing on their account. The same commit often
carries quieter things — your real name in a path, your Windows username in a log line,
your home IP in a test fixture.

`publish-guard` runs before the commit and refuses to let those through.

- 🔑 **Secrets** — delegates to [gitleaks](https://github.com/gitleaks/gitleaks), which
  does this far better than any home-grown regex.
- 🪪 **Identity** — adds rules gitleaks does not have: user-profile paths, private IPs,
  emails, ID / phone number shapes, and **your own literal identifiers**.
- 🧩 **Your rules stay yours** — names, hostnames, home IPs live in a gitignored
  `guard.config.json`. The published package contains no personal data.
- 🪝 **One command to disarm the risk** — `install-hook` adds a pre-commit gate.
- 👀 **Read-only** — it reports; it never edits or deletes your files.

> 中文一句话：提交前自动拦住密钥和你自己的身份信息（用户名、主机名、路径、IP、手机号），
> 私有规则放在本地 `guard.config.json`，包里不含任何个人信息。

## Install

```bash
git clone <this-repo>
cd dsh-tools
npm link          # exposes the `publish-guard` command
# or run it directly:
node bin/publish-guard.mjs scan
```

Requires Node 18+. `gitleaks` is optional but strongly recommended:
`winget install Gitleaks.Gitleaks` · `brew install gitleaks` · [releases](https://github.com/gitleaks/gitleaks/releases).

## Use

```bash
publish-guard init                 # create guard.config.json from the example
# edit guard.config.json → put YOUR identifiers in literalTerms
publish-guard scan                 # scan the working tree (skips gitignored files)
publish-guard scan --history       # also scan old commits
publish-guard scan --staged        # only what git staged (what the hook runs)
publish-guard scan --fail-on high  # only high-severity findings block
publish-guard install-hook         # block commits that produce findings
```

Exit codes: `0` clean, `1` findings, `2` error — so it drops straight into CI.

## Config

`guard.config.json` (gitignored by the bundled `.gitignore`):

```json
{
  "literalTerms": ["your-real-name", "your-hostname", "your-proxy-domain"],
  "allow": ["test/fixtures/**"],
  "ignorePaths": [".git/**", "node_modules/**"],
  "gitleaks": { "enabled": true, "scanHistory": false },
  "failOn": "any"
}
```

| key | meaning |
|---|---|
| `literalTerms` | exact strings that must never be published (names, hostnames, home IP, subscription domains) |
| `allow` | glob paths exempt from these rules (test fixtures, docs) |
| `ignorePaths` | glob paths never scanned |
| `respectGitignore` | skip files git already ignores (default `true`) |
| `gitleaks.enabled` | set `false` to run identity rules only |
| `failOn` | `any` (default) or `high` |

## What it will not do

- It will not tell you the matched secret — output is masked.
- It will not stop `git commit --no-verify`. That is deliberate: a gate should be
  impossible to trip by accident, not impossible to override.
- It does not protect you from a secret that was already public. Rotate it.

## Why not just gitleaks?

You should use both. gitleaks is a credential scanner; this is a **publish policy**.
The rules that identify a person (paths, LAN IPs, a name in a comment) are not secrets
and no general scanner knows who you are — so the local config is the point.

## License

MIT
