#!/usr/bin/env node
/**
 * publish-guard — stop secrets and personal identifiers before they reach a repo.
 *
 * Design rules:
 *  - Nothing personal ships in this package. Your names, hostnames, paths and
 *    literal IPs live in a LOCAL guard.config.json that is gitignored.
 *  - gitleaks does the secret detection (it is better at it than any regex we
 *    would write). This tool adds local-identity rules and one policy gate.
 *  - Read-only by default. It reports; it never edits or deletes your files.
 */
import { runCli } from '../src/cli.mjs'

runCli(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (err) => {
    console.error(`publish-guard: ${err?.message ?? err}`)
    process.exit(2)
  },
)
