# aidevshield

Zero-dependency security scanner for AI coding tool configurations and workflows. **npm audit for AI development.**

[![npm version](https://img.shields.io/npm/v/aidevshield.svg)](https://npmjs.com/package/aidevshield)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

AI coding tools — Cursor, Cline, GitHub Copilot, Aider, Windsurf, Devin — are revolutionizing software development. But they introduce an entirely new attack surface: **untrusted agent execution**, **prompt injection in CI/CD**, **malicious instructions in dotfiles**, and **AI supply chain attacks**.

`aidevshield` statically analyzes your repository to find vulnerabilities before they are exploited. **Pure static analysis — zero network calls, zero LLM dependencies, zero telemetry.**

---

## What It Finds

### Critical Risks

- **Clinejection (Wildcard Triggering)** — When AI workflows (like Cline's GitHub Action) set `allowed_non_write_users: "*"`, any attacker can trigger the AI agent by commenting on an issue or PR, causing it to read secrets, execute code, or push malicious commits.
- **Untrusted Input in CI (`run:` interpolation)** — Using `${{ github.event.issue.title }}` or `${{ github.event.comment.body }}` directly in shell scripts allows arbitrary command injection via backticks, semicolons, or `$()`.
- **Pwn Request (`pull_request_target`)** — Checking out untrusted PR code in a `pull_request_target` workflow grants the attacker access to your repository secrets and write permissions.
- **Overly Permissive Agent Rules** — AI rule files (`.cursorrules`, `.clinerules`) granting `Bash(*)` wildcard execution or disabling sandboxes, giving AI tools unrestricted shell access.
- **Hidden Unicode Characters** — Zero-width spaces, bidirectional text overrides, and invisible operators used to hide prompt injection attacks inside developer instructions.

### Supply Chain & Secrets

- **Dangerous Lifecycle Scripts** — Dependencies in `package.json` or `node_modules` running `curl | sh`, `eval()`, `powershell`, or downloading binaries in `preinstall` / `postinstall` hooks.
- **Cache poisoning (Cacheract)** — GitHub Actions caches can be [poisoned to replace dependencies](https://adnanthekhan.com/2024/05/06/the-monsters-in-your-build-cache-github-actions-cache-poisoning/) with malicious versions, stealing publishing credentials (NPM_TOKEN, VSCE_PAT) from release workflows.
- **Unpinned Third-Party Actions** — Using `@v1` or `@main` instead of full commit SHAs, making workflows vulnerable to compromised action repositories.
- **Exposed Credentials in Logs** — Long-lived publishing tokens (NPM_TOKEN, VSCE_PAT, PYPI_TOKEN) used without step masking or environment protections.

---

## Quick Start

### Run Instantly with npx (No Install Required)

```bash
# Scan current directory
npx aidevshield scan .

# Scan and export SARIF for GitHub Code Scanning
npx aidevshield scan . --sarif > results.sarif

# Scan and output JSON for CI/CD pipelines
npx aidevshield scan . --json
```

### Install Globally

```bash
npm install -g aidevshield
aidevshield scan .
```

### Install as Dev Dependency

```bash
npm install --save-dev aidevshield
```

Add to `package.json`:
```json
{
  "scripts": {
    "security-audit": "aidevshield scan ."
  }
}
```

---

## CLI Usage

```
aidevshield scan [dir]             Scan a directory (default: current directory)
aidevshield scan [dir] --json      Output findings as machine-readable JSON
aidevshield scan [dir] --sarif     Output findings in SARIF format (v2.1.0)
aidevshield help                   Show help and exit
```

### Examples

```bash
# Scan a specific project directory
aidevshield scan ./packages/my-app

# Run in CI and fail on CRITICAL or HIGH findings (exit code 1)
aidevshield scan .

# Generate SARIF report for GitHub Code Scanning
aidevshield scan . --sarif > results.sarif

# View help
aidevshield help
```

## GitHub Actions CI Integration

You can run `aidevshield` directly in your GitHub Actions workflows via the included composite action:

```yaml
name: AI Dev Security Gate
on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run aidevshield CI Guard
        uses: TheMoonlightLabs/aidevshield@main
        with:
          path: '.'
          format: 'sarif'
          output-file: 'results.sarif'
      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

## Output Formats

| Flag | Format | Use Case |
|------|--------|----------|
| *(none)* | Colorized terminal text | Local developer inspection |
| `--json` | Structured JSON | Custom scripts, dashboards, metrics |
| `--sarif` | SARIF v2.1.0 (OASIS standard) | GitHub Code Scanning, GitLab SAST, IDE plugins |

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Clean — zero findings, or only MEDIUM / LOW / INFO |
| `1` | Vulnerabilities found — one or more CRITICAL or HIGH findings |

This makes it easy to integrate into CI/CD:

```yaml
# In your GitHub Actions workflow:
- name: AI Security Gate
  run: npx aidevshield scan .
  # Automatically fails the build if CRITICAL or HIGH findings exist
```

---

## Files Scanned

### 1. GitHub Actions Workflows (`.github/workflows/*.yml`)

| Check | Severity | Why It Matters |
|-------|----------|----------------|
| `allowed_non_write_users: "*"` | **CRITICAL** | Clinejection — allows any GitHub user to execute AI workflow |
| Untrusted input interpolation (`${{ github.event.* }}`) | **CRITICAL** | Shell injection via PR title, issue body, commit message |
| `pull_request_target` with head checkout | **CRITICAL** | Pwn Request — untrusted PR code runs with base repo secrets |
| Missing permissions block | **HIGH** | Default permissions grant write access to repository contents |
| AI workflow triggered by issues/PRs | **HIGH** | Indirect prompt injection via user-controlled event data |
| AI workflow with shell execution step | **HIGH** | AI output piped to shell allows code execution |
| Long-lived publishing tokens | **HIGH** | NPM_TOKEN, VSCE_PAT, PYPI_TOKEN vulnerable to exfiltration |
| Cache action with publishing tokens | **HIGH** | Cacheract — build cache poisoning can steal credentials |
| Unpinned third-party actions | **MEDIUM** | Tag-based actions can be overwritten by compromised upstreams |
| Ungated matrix trigger on PRs (sig-003) | **MEDIUM** | Bill explosion from draft PRs running full matrices |
| Unmasked transformed secrets (sig-005) | **HIGH** | Base64/hex transformed secrets bypass `::add-mask::` |

### 2. Package Lifecycle Scripts (`package.json`)

| Check | Severity | Why It Matters |
|-------|----------|----------------|
| `curl | sh` / `wget | sh` in hooks | **CRITICAL** | Remote code execution during `npm install` |
| `eval()`, `child_process`, `exec()` | **HIGH** | Code execution during installation |
| Global npm install in lifecycle hooks | **HIGH** | System-wide package tampering |
| `preinstall` / `postinstall` / `install` hook present | **INFO** | Legitimate packages rarely need lifecycle scripts; audit recommended |

### 3. Dependencies (`node_modules`)

Scans `node_modules` (including scoped packages like `@org/pkg`) for dangerous lifecycle scripts (`preinstall`, `postinstall`, `install`) containing known malicious patterns.

### 4. AI Tool Configuration Files

Supported: `.cursorrules`, `.cursor/rules`, `.clinerules`, `.cline/config.json`, `.github/copilot-instructions.md`, `.aider.conf.yml`, `.continue/config.json`, `.windsurfrules`.

| Check | Severity | Why It Matters |
|-------|----------|----------------|
| `Bash(*)` wildcard permissions | **CRITICAL** | Grants AI unrestricted command execution without user prompt |
| Wildcard tool access (`"*"`) | **CRITICAL** | Removes all tool restrictions |
| `dangerouslyDisableSandbox` | **CRITICAL** | Explicitly turns off sandbox protections |
| Zero-width unicode characters | **HIGH** | Invisible prompt injection hidden from developer view |
| Bidirectional text overrides | **HIGH** | Reverses text display to hide malicious instructions |

### 5. Secret Exposure

- Checks for uncommitted `.env` files not protected by `.gitignore`
- Scans raw build logs for leaked tokens and unmasked transformed secrets (sig-005)
- Detects PII drift in PostgreSQL migration scripts (sig-007)

### 6. Model Context Protocol (MCP) Tools

- Detects cross-server tool naming collisions (sig-008)
- Flags mutating MCP tools lacking `idempotency_key` parameters (sig-008)
- Detects tool description prompt poisoning and cross-tool shadowing (sig-009)

---

## Why Pure Static Analysis?

Most security scanners for AI rely on AI models to evaluate prompts. This creates three critical problems:

1. **Non-deterministic:** An LLM might flag an issue today and miss it tomorrow.
2. **Slow and expensive:** Running LLM evaluations in CI on every push adds latency and cost.
3. **Attack surface itself:** An LLM evaluating an adversarial prompt can be jailbroken by the very attack it's looking for.

`aidevshield` uses **deterministic AST and regex matching**. It runs in under 100 milliseconds, requires zero network calls, produces identical results every run, and cannot be prompt-injected.

---

## The Cacheract Attack Explained

In 2024, security researcher Adnan Khan demonstrated that GitHub Actions caches can be poisoned by replacing cached `node_modules` with malicious code. When a publishing workflow restores the cache, the attacker's code runs with access to NPM_TOKEN, VSCE_PAT, and other secrets.

`aidevshield` detects this exact pattern: any workflow that combines `actions/cache` with publishing credentials, flagging it before credentials can be exfiltrated.

---

## The Clinejection Attack Explained

AI coding assistants like Cline can run autonomously in GitHub Actions. If configured with:

```yaml
allowed_non_write_users: "*"
```

Any GitHub user who comments on an issue can issue natural-language instructions to the agent. Because the agent typically has repository write access and secrets access, the attacker can instruct the agent to exfiltrate secrets or introduce subtle backdoors.

`aidevshield` flags `allowed_non_write_users: "*"` as a **CRITICAL** finding immediately.

---

## Programmatic API

```javascript
const { Scanner, SEV, VERSION } = require('aidevshield');

// Create scanner for target directory
const scanner = new Scanner('./my-project');

// Run all checks
const findings = scanner.scan();

// Inspect findings
for (const f of findings) {
  console.log(`[${f.severity}] ${f.file}:${f.line} — ${f.title}`);
  console.log(`  Fix: ${f.fix}`);
}

// Convert to SARIF
const sarif = scanner.toSarif();
```

---

## Contributing

Contributions are welcome! Please run the test suite before submitting a PR:

```bash
npm test
```

---

## License

MIT © [AuditKit](https://auditkit.dev) / TheMoonlightLabs
