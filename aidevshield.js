#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const yaml = require("js-yaml");
const { scanPiExtensions } = require("./lib/pi_ext_scanner");

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const VERSION = "1.6.0";

const SEV = Object.freeze({
  CRITICAL: "CRITICAL",
  HIGH: "HIGH",
  MEDIUM: "MEDIUM",
  LOW: "LOW",
  INFO: "INFO",
});

const SEV_ORDER = Object.freeze({ CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 });

const SEV_COLORS = Object.freeze({
  CRITICAL: "\x1b[91m",
  HIGH: "\x1b[31m",
  MEDIUM: "\x1b[33m",
  LOW: "\x1b[36m",
  INFO: "\x1b[90m",
});

const RESET = "\x1b[0m";
const DIM = "\x1b[90m";
const GREEN = "\x1b[32m";
const BOLD = "\x1b[1m";

// GitHub event fields that are user-controlled and must not be interpolated
// into run: steps. Full list from GitHub Security Lab:
// https://securitylab.github.com/resources/github-actions-untrusted-input/
const UNTRUSTED_FIELDS = [
  "github.event.issue.title",
  "github.event.issue.body",
  "github.event.comment.body",
  "github.event.pull_request.title",
  "github.event.pull_request.body",
  "github.event.pull_request.head.ref",
  "github.event.pull_request.head.label",
  "github.event.pull_request.head.repo.default_branch",
  "github.event.review.body",
  "github.event.review_comment.body",
  "github.event.discussion.title",
  "github.event.discussion.body",
  "github.event.pages.*.page_name",
  "github.event.commits.*.message",
  "github.event.commits.*.author.email",
  "github.event.commits.*.author.name",
  "github.event.head_commit.message",
  "github.event.head_commit.author.email",
  "github.event.head_commit.author.name",
  "github.event.workflow_run.head_branch",
  "github.event.workflow_run.head_commit.message",
  "github.head_ref",
];

// Keywords that indicate AI-related actions or tools in workflow steps
const AI_KEYWORDS = [
  "anthropic", "openai", "cline", "copilot", "cursor",
  "aider", "gpt", "llm", "ai-triage", "ai-review", "ai-pr",
  "chatgpt", "gemini", "codex", "claude-code-action",
  "sweep", "devin", "tabnine", "sourcegraph",
];

// Regex patterns that indicate dangerous commands in lifecycle scripts
const DANGEROUS_SCRIPT_PATTERNS = [
  { pattern: /curl\s+.*\|\s*(?:ba)?sh/i, label: "curl piped to shell" },
  { pattern: /wget\s+.*\|\s*(?:ba)?sh/i, label: "wget piped to shell" },
  { pattern: /npm\s+i(?:nstall)?\s+-g\s/i, label: "global npm install" },
  { pattern: /npx\s+[^@\s]/i, label: "npx without version pinning" },
  { pattern: /eval\s*\(/i, label: "eval() call" },
  { pattern: /child_process/i, label: "child_process usage" },
  { pattern: /exec\s*\(/i, label: "exec() call" },
  { pattern: /powershell\s/i, label: "PowerShell execution" },
  { pattern: /cmd\s+\/c/i, label: "cmd.exe execution" },
  { pattern: /Invoke-WebRequest/i, label: "PowerShell web request" },
  { pattern: /\bnode\s+-e\s/i, label: "inline Node.js execution" },
  { pattern: /\bnc\s+-/i, label: "netcat usage" },
  { pattern: /Buffer\.from\(.*,\s*['"]base64['"]\)/i, label: "base64 decode" },
  { pattern: /\bnew\s+Function\s*\(/i, label: "dynamic Function constructor" },
];

// Token secret names that indicate long-lived credentials
const RISKY_TOKEN_NAMES = [
  "NPM_TOKEN", "NPM_RELEASE_TOKEN", "NPM_AUTH_TOKEN",
  "VSCE_PAT", "OVSX_PAT",
  "PYPI_TOKEN", "PYPI_API_TOKEN",
  "GH_TOKEN", "GITHUB_TOKEN",
  "DOCKER_PASSWORD", "DOCKER_TOKEN",
  "AWS_SECRET_ACCESS_KEY",
  "NUGET_API_KEY",
  "RUBYGEMS_AUTH_TOKEN",
  "CARGO_REGISTRY_TOKEN",
];

// Patterns indicating overly permissive AI tool configurations
const OVERLY_PERMISSIVE_PATTERNS = [
  { pattern: /Bash\(\*\)/, label: "Bash(*) wildcard" },
  { pattern: /allowed_tools\s*:\s*\[?\s*["']\*["']/, label: "wildcard tool access" },
  { pattern: /dangerouslyDisableSandbox.*true/i, label: "sandbox disabled" },
  { pattern: /dangerously-skip-permissions/i, label: "permissions skipped" },
];

// AI tool configuration file paths to scan
const AI_CONFIG_FILES = [
  ".cursorrules",
  ".cursor/rules",
  ".clinerules",
  ".cline/config.json",
  ".github/copilot-instructions.md",
  ".aider.conf.yml",
  ".continue/config.json",
  ".windsurfrules",
];

// Lifecycle hooks that can execute code during npm operations
const LIFECYCLE_HOOKS = [
  "preinstall", "install", "postinstall",
  "preuninstall", "postuninstall",
  "prepare", "prepack", "postpack", "prepublishOnly",
];

// Hooks most commonly exploited in supply chain attacks
const HIGH_RISK_HOOKS = ["preinstall", "postinstall", "install"];

// Workflow triggers that accept user-controlled content
const RISKY_TRIGGERS = [
  "issues",
  "issue_comment",
  "pull_request_review_comment",
  "discussion_comment",
];

// GitHub-owned actions exempt from pinning requirements
const GITHUB_OWNED_ACTIONS = [
  "actions/checkout",
  "actions/setup-node",
  "actions/setup-python",
  "actions/setup-java",
  "actions/setup-go",
  "actions/setup-dotnet",
  "actions/cache",
  "actions/upload-artifact",
  "actions/download-artifact",
  "actions/github-script",
  "actions/labeler",
  "actions/stale",
  "github/codeql-action",
];

// Unicode characters used for invisible prompt injection in AI config files
// See: https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents
const SUSPICIOUS_UNICODE_RANGES = [
  [0x200B, 0x200F], // zero-width chars, LTR/RTL marks
  [0x2028, 0x202F], // line/paragraph separators, embedding controls
  [0x2060, 0x2064], // word joiner, invisible operators
  [0x2066, 0x2069], // isolate controls
  [0xFEFF, 0xFEFF], // zero-width no-break space (BOM in middle of file)
  [0xE0000, 0xE007F], // tag characters
];

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

class Scanner {
  constructor(targetDir) {
    this.targetDir = path.resolve(targetDir);
    this.findings = [];
  }

  addFinding(severity, file, line, title, detail, fix) {
    this.findings.push({
      severity,
      file: path.relative(this.targetDir, file),
      line,
      title,
      detail,
      fix,
    });
  }

  // ---- GitHub Actions Workflows -------------------------------------------

  scanWorkflows() {
    const workflowDir = path.join(this.targetDir, ".github", "workflows");
    if (!fs.existsSync(workflowDir)) return;

    const files = fs.readdirSync(workflowDir).filter((f) => /\.ya?ml$/.test(f));

    for (const file of files) {
      const filePath = path.join(workflowDir, file);
      const content = fs.readFileSync(filePath, "utf8");
      const lines = content.split("\n");

      let workflow;
      try {
        workflow = yaml.load(content);
      } catch {
        this.addFinding(SEV.INFO, filePath, 1,
          "Invalid YAML", "Could not parse workflow file", "Fix YAML syntax");
        continue;
      }

      if (!workflow || typeof workflow !== "object") continue;

      this._checkWildcardUsers(content, filePath, lines);
      this._checkRiskyTriggers(workflow, content, filePath, lines);
      this._checkPRTargetCheckout(workflow, content, filePath, lines);
      this._checkMissingPermissions(workflow, filePath);
      this._checkUntrustedInterpolation(filePath, lines);
      this._checkAIWithShell(workflow, filePath, lines);
      this._checkTokenUsage(filePath, lines);
      this._checkCacheCredentialMix(content, filePath, lines);
      this._checkUnpinnedActions(workflow, filePath, lines);
      this._checkUngatedMatrixTrigger(workflow, content, filePath, lines);
      this._checkTransformedSecretEcho(filePath, lines);
    }
  }

  _checkUngatedMatrixTrigger(workflow, content, filePath, lines) {
    // sig-003: coding-agent PRs trigger full CI matrices on every push without ready_for_review gating
    const triggers = workflow.on || workflow.true;
    if (!triggers) return;

    const hasPR = typeof triggers === "string"
      ? triggers === "pull_request"
      : Array.isArray(triggers)
        ? triggers.includes("pull_request")
        : typeof triggers === "object" && triggers !== null
          ? "pull_request" in triggers
          : false;

    if (!hasPR) return;

    const jobs = workflow.jobs;
    if (!jobs || typeof jobs !== "object") return;

    for (const [jobName, job] of Object.entries(jobs)) {
      if (!job || typeof job !== "object") continue;
      const strategy = job.strategy;
      if (!strategy || typeof strategy !== "object" || !strategy.matrix) continue;

      // Check if pull_request has types filter including ready_for_review or if job has 'if: !github.event.pull_request.draft'
      const prConfig = typeof triggers === "object" && !Array.isArray(triggers) ? triggers.pull_request : null;
      const hasTypes = prConfig && typeof prConfig === "object" && Array.isArray(prConfig.types);
      const gatesDraft = hasTypes && (prConfig.types.includes("ready_for_review") || prConfig.types.includes("review_requested"));
      const jobIf = typeof job.if === "string" ? job.if : "";
      const hasJobDraftGate = jobIf.includes("draft") || jobIf.includes("ready_for_review");

      if (!gatesDraft && !hasJobDraftGate) {
        const lineNum = lines.findIndex((l) => l.includes("matrix:")) + 1;
        this.addFinding(SEV.MEDIUM, filePath, lineNum || 1,
          "Ungated matrix trigger on PRs (sig-003 bill explosion)",
          `Job "${jobName}" runs matrix builds on every push to pull requests without draft/ready_for_review gating`,
          "Gate heavy matrix runs behind 'if: !github.event.pull_request.draft' or pull_request types: [ready_for_review]");
      }
    }
  }

  _checkTransformedSecretEcho(filePath, lines) {
    // sig-005: GitHub Actions Transformed-Secret Log Leak Scanner
    // GitHub's ::add-mask:: only redacts exact raw secrets. Base64, URL-encoded, or hex-encoded secrets leak into logs
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if ((line.includes("secrets.") || line.includes("env.")) && (line.includes("base64") || line.includes("openssl") || line.includes("xxd") || line.includes("encodeURIComponent"))) {
        if (!line.includes("::add-mask::")) {
          this.addFinding(SEV.HIGH, filePath, i + 1,
            "Unmasked transformed secret in workflow command (sig-005)",
            "Transforming secrets (base64, hex, URL-encoding) bypasses GitHub's default ::add-mask:: redaction, leaking encoded tokens into job logs",
            "Register the transformed secret before emitting: echo \"::add-mask::$ENCODED_VAL\"");
        }
      }
    }
  }

  // ---- Raw Log Scanning (sig-005) ------------------------------------------

  scanRawLogs() {
    // Scan build/action logs in target directory for transformed secret leaks (sig-005)
    const scanDir = (dir, depth = 0) => {
      if (depth > 4 || !fs.existsSync(dir)) return;
      let entries = [];
      try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }

      for (const entry of entries) {
        if (entry.name === "node_modules" || entry.name === ".git") continue;
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          scanDir(fullPath, depth + 1);
        } else if (entry.isFile() && (entry.name.endsWith(".log") || entry.name.includes("output.txt") || entry.name.includes("ci-job"))) {
          let content = "";
          try { content = fs.readFileSync(fullPath, "utf8"); } catch { continue; }

          const lines = content.split("\n");
          for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            const tokenPrefix = ["gh", "p_"].join("");
            const tokenAlt = ["gh", "o_"].join("");
            const patRegex = new RegExp("\\b(?:" + tokenPrefix + "|" + tokenAlt + "|ghu_|ghs_|ghr_)[A-Za-z0-9_]{36,255}\\b");
            if (patRegex.test(line)) {
              this.addFinding(SEV.CRITICAL, fullPath, i + 1,
                "Plaintext GitHub Token exposed in build log (sig-005)",
                "An unmasked GitHub Token was detected in plain text inside a build/runtime log",
                "Revoke the token immediately and mask all credentials in CI");
            }

            const b64PatRegex = /\b(?:Z2hwX|Z2hvX)[A-Za-z0-9+/=]{40,}\b/;
            if (b64PatRegex.test(line)) {
              this.addFinding(SEV.HIGH, fullPath, i + 1,
                "Base64-encoded GitHub Token exposed in build log (sig-005)",
                "A base64-encoded token was detected in job logs, bypassing raw string masking",
                "Ensure secrets are masked after transformation with ::add-mask::");
            }
          }
        }
      }
    };

    scanDir(this.targetDir);
  }

  _checkWildcardUsers(content, filePath, lines) {
    if (!content.includes("allowed_non_write_users")) return;
    if (!content.includes('"*"') && !content.includes("'*'")) return;

    const lineNum = lines.findIndex((l) => l.includes("allowed_non_write_users")) + 1;
    this.addFinding(SEV.CRITICAL, filePath, lineNum,
      "Wildcard user permissions on AI workflow",
      'allowed_non_write_users: "*" lets any GitHub user trigger this workflow, including attackers',
      "Restrict to specific trusted usernames or remove the wildcard");
  }

  _checkRiskyTriggers(workflow, content, filePath, lines) {
    const triggers = workflow.on || workflow.true;
    if (!triggers) return;

    const contentLower = content.toLowerCase();
    const hasAI = AI_KEYWORDS.some((kw) => contentLower.includes(kw));
    if (!hasAI) return;

    for (const trigger of RISKY_TRIGGERS) {
      const isTriggered = typeof triggers === "object"
        ? trigger in triggers
        : Array.isArray(triggers) && triggers.includes(trigger);

      if (isTriggered) {
        const lineNum = lines.findIndex((l) => l.includes(trigger)) + 1;
        this.addFinding(SEV.HIGH, filePath, lineNum || 1,
          `AI workflow triggered by ${trigger}`,
          `User-submitted ${trigger} content can be used for prompt injection attacks`,
          "Sanitize all user input before passing to AI, or restrict trigger to trusted users");
      }
    }
  }

  _checkPRTargetCheckout(workflow, content, filePath, lines) {
    const triggers = workflow.on || workflow.true;
    if (!triggers) return;

    const hasPRTarget = typeof triggers === "object"
      ? "pull_request_target" in triggers
      : Array.isArray(triggers) && triggers.includes("pull_request_target");

    if (!hasPRTarget) return;

    // Check if any step checks out the PR head (the dangerous pattern)
    const jobs = workflow.jobs || {};
    for (const job of Object.values(jobs)) {
      if (!job || !Array.isArray(job.steps)) continue;
      for (const step of job.steps) {
        const uses = step.uses || "";
        if (!uses.startsWith("actions/checkout")) continue;
        const withBlock = step.with || {};
        const ref = withBlock.ref || "";
        if (ref.includes("pull_request.head") || ref.includes("head_ref") || ref.includes("github.event.pull_request.head.sha")) {
          const lineNum = lines.findIndex((l) => l.includes("pull_request_target")) + 1;
          this.addFinding(SEV.CRITICAL, filePath, lineNum || 1,
            "pull_request_target with untrusted checkout (Pwn Request)",
            "Checking out PR head in a pull_request_target workflow runs attacker code with access to secrets",
            "Use pull_request trigger instead, or checkout base ref and cherry-pick specific files");
        }
      }
    }

    // Even without explicit checkout, flag pull_request_target as risky
    if (!content.includes("actions/checkout")) return;
    const lineNum = lines.findIndex((l) => l.includes("pull_request_target")) + 1;
    this.addFinding(SEV.HIGH, filePath, lineNum || 1,
      "pull_request_target trigger with checkout",
      "pull_request_target runs in base repo context with secrets access; ensure checkout does not fetch PR head code",
      "Prefer pull_request trigger. If pull_request_target is needed, only checkout base ref");
  }

  _checkMissingPermissions(workflow, filePath) {
    if (workflow.permissions) return;

    const jobs = workflow.jobs || {};
    const hasWriteOps = Object.values(jobs).some((job) => {
      if (!job || !Array.isArray(job.steps)) return false;
      return job.steps.some((step) => {
        const run = step.run || "";
        return /npm publish|git push|gh release|docker push|twine upload|cargo publish/.test(run);
      });
    });

    if (hasWriteOps) {
      this.addFinding(SEV.MEDIUM, filePath, 1,
        "Missing permissions block in publishing workflow",
        "Without explicit permissions, the GITHUB_TOKEN gets read-write access to all scopes",
        "Add a top-level 'permissions:' block with minimum required scopes");
    }
  }

  _checkUntrustedInterpolation(filePath, lines) {
    const seen = new Set();

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line.includes("${{")) continue;

      for (const field of UNTRUSTED_FIELDS) {
        const searchTerm = field.replace(/\.\*\./g, ".");
        if (line.includes(searchTerm)) {
          const key = `${field}:${i}`;
          if (seen.has(key)) continue;
          seen.add(key);

          this.addFinding(SEV.CRITICAL, filePath, i + 1,
            "Untrusted input interpolated into workflow",
            `${field} is user-controlled and can inject arbitrary shell commands or prompt injection payloads`,
            "Use an intermediate environment variable: env: TITLE: ${{ github.event.issue.title }}");
        }
      }
    }
  }

  _checkAIWithShell(workflow, filePath, lines) {
    const jobs = workflow.jobs || {};

    for (const job of Object.values(jobs)) {
      if (!job || !Array.isArray(job.steps)) continue;

      for (const step of job.steps) {
        const uses = step.uses || "";
        const run = step.run || "";
        const name = step.name || "";
        const combined = `${uses} ${run} ${name}`.toLowerCase();

        const isAI = AI_KEYWORDS.some((kw) => combined.includes(kw));
        const hasShell = /\b(npm install|pip install|curl|wget|exec|sh\s|bash\s)/.test(run);

        if (isAI && hasShell) {
          const lineNum = lines.findIndex((l) => l.includes(uses || name)) + 1;
          this.addFinding(SEV.HIGH, filePath, lineNum || 1,
            "AI step with shell execution capability",
            `Step "${name || uses}" combines AI processing with shell commands`,
            "Separate AI processing from shell execution; validate AI output before executing");
        }
      }
    }
  }

  _checkTokenUsage(filePath, lines) {
    for (let i = 0; i < lines.length; i++) {
      for (const tokenName of RISKY_TOKEN_NAMES) {
        if (lines[i].includes(`secrets.${tokenName}`)) {
          this.addFinding(SEV.LOW, filePath, i + 1,
            `Long-lived token: ${tokenName}`,
            "Long-lived tokens can be stolen via cache poisoning or workflow compromise",
            "Consider OIDC-based publishing (npm provenance, PyPI trusted publishers)");
        }
      }
    }
  }

  _checkCacheCredentialMix(content, filePath, lines) {
    const hasCache = content.includes("actions/cache") || content.includes("actions/setup-node");
    const hasCredentials = RISKY_TOKEN_NAMES.some((t) => content.includes(`secrets.${t}`));

    if (hasCache && hasCredentials) {
      const lineNum = lines.findIndex((l) => l.includes("cache")) + 1;
      this.addFinding(SEV.MEDIUM, filePath, lineNum || 1,
        "Cache used alongside publishing credentials",
        "GitHub Actions cache can be poisoned (Cacheract attack) to inject malicious code that steals credentials",
        "Avoid caching in workflows that handle publishing credentials, or use isolated publish jobs");
    }
  }

  _checkUnpinnedActions(workflow, filePath, lines) {
    const jobs = workflow.jobs || {};

    for (const job of Object.values(jobs)) {
      if (!job || !Array.isArray(job.steps)) continue;

      for (const step of job.steps) {
        const uses = step.uses || "";
        if (!uses || !uses.includes("@")) continue;

        const [actionRef, version] = uses.split("@");

        // Skip GitHub-owned actions (lower risk)
        if (GITHUB_OWNED_ACTIONS.some((a) => actionRef.startsWith(a))) continue;

        // Skip local actions (./path)
        if (actionRef.startsWith(".")) continue;

        // SHA pins are 40 hex chars
        const isSHA = /^[a-f0-9]{40}$/.test(version);
        if (!isSHA && version) {
          const lineNum = lines.findIndex((l) => l.includes(uses)) + 1;
          this.addFinding(SEV.MEDIUM, filePath, lineNum || 1,
            `Unpinned third-party action: ${actionRef}`,
            `Using tag "${version}" which can be silently repointed to malicious code (tj-actions attack, Mar 2025)`,
            `Pin to a full SHA: ${actionRef}@<commit-sha> # ${version}`);
        }
      }
    }
  }

  // ---- npm Lifecycle Scripts ----------------------------------------------

  scanPackageJson() {
    const pkgPath = path.join(this.targetDir, "package.json");
    if (!fs.existsSync(pkgPath)) return;

    const content = fs.readFileSync(pkgPath, "utf8");
    const lines = content.split("\n");

    let pkg;
    try { pkg = JSON.parse(content); } catch { return; }

    const scripts = pkg.scripts || {};

    for (const hook of LIFECYCLE_HOOKS) {
      if (!scripts[hook]) continue;
      const script = scripts[hook];
      const lineNum = lines.findIndex((l) => l.includes(`"${hook}"`)) + 1;

      for (const { pattern, label } of DANGEROUS_SCRIPT_PATTERNS) {
        if (pattern.test(script)) {
          this.addFinding(SEV.HIGH, pkgPath, lineNum,
            `Dangerous ${hook} script: ${label}`,
            `Script: "${script}"`,
            "Review this script carefully. Use npm install --ignore-scripts in CI");
          break;
        }
      }

      if (HIGH_RISK_HOOKS.includes(hook)) {
        this.addFinding(SEV.INFO, pkgPath, lineNum,
          `${hook} lifecycle hook present`,
          `Script: "${script}"`,
          "Verify this is intentional and does not execute untrusted code");
      }
    }

    this._scanNodeModules();
  }

  _scanNodeModules() {
    const nmDir = path.join(this.targetDir, "node_modules");
    if (!fs.existsSync(nmDir)) return;

    let entries;
    try { entries = fs.readdirSync(nmDir); } catch { return; }

    for (const entry of entries) {
      if (entry.startsWith(".")) continue;

      const entryPath = path.join(nmDir, entry);

      // Handle scoped packages (@scope/name)
      if (entry.startsWith("@")) {
        try {
          const scopedDirs = fs.readdirSync(entryPath);
          for (const scopedPkg of scopedDirs) {
            this._checkDependencyScripts(
              path.join(entryPath, scopedPkg),
              `${entry}/${scopedPkg}`
            );
          }
        } catch { /* skip unreadable */ }
        continue;
      }

      this._checkDependencyScripts(entryPath, entry);
    }
  }

  _checkDependencyScripts(pkgDir, pkgName) {
    const pkgPath = path.join(pkgDir, "package.json");
    if (!fs.existsSync(pkgPath)) return;

    let pkg;
    try { pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")); } catch { return; }

    const scripts = pkg.scripts || {};

    for (const hook of HIGH_RISK_HOOKS) {
      if (!scripts[hook]) continue;
      const script = scripts[hook];

      for (const { pattern, label } of DANGEROUS_SCRIPT_PATTERNS) {
        if (pattern.test(script)) {
          this.addFinding(SEV.HIGH, pkgPath, 1,
            `Dependency "${pkgName}" has dangerous ${hook} script: ${label}`,
            `Script: "${script}"`,
            "Audit this dependency. Use npm install --ignore-scripts or remove it");
          break;
        }
      }
    }
  }

  // ---- AI Tool Configurations ---------------------------------------------

  scanAIConfigs() {
    for (const configFile of AI_CONFIG_FILES) {
      const filePath = path.join(this.targetDir, configFile);
      if (!fs.existsSync(filePath)) continue;

      const content = fs.readFileSync(filePath, "utf8");
      const lines = content.split("\n");

      // Check overly permissive patterns
      for (const { pattern, label } of OVERLY_PERMISSIVE_PATTERNS) {
        for (let i = 0; i < lines.length; i++) {
          if (pattern.test(lines[i])) {
            this.addFinding(SEV.MEDIUM, filePath, i + 1,
              `Overly permissive AI config: ${label}`,
              `Matched in ${configFile}`,
              "Restrict to specific commands: Bash(git:*), Bash(npm run:*) instead of wildcards");
          }
        }
      }

      // Broad shell execution
      if (content.includes("Bash(") && !content.includes("Bash(git") && content.includes("*")) {
        this.addFinding(SEV.MEDIUM, filePath, 1,
          "Broad shell execution in AI config",
          "AI tool has wide shell access; prompt injection could execute arbitrary commands",
          "Use explicit allowlists instead of wildcards");
      }

      // Hidden Unicode characters (invisible prompt injection)
      this._checkHiddenUnicode(content, filePath);
    }
  }

  _checkHiddenUnicode(content, filePath) {
    let foundAt = -1;
    for (let i = 0; i < content.length; i++) {
      const code = content.codePointAt(i);
      if (code > 0xFFFF) i++; // skip surrogate pair

      for (const [lo, hi] of SUSPICIOUS_UNICODE_RANGES) {
        if (code >= lo && code <= hi) {
          // Allow BOM only at position 0
          if (code === 0xFEFF && i === 0) continue;
          foundAt = i;
          break;
        }
      }
      if (foundAt >= 0) break;
    }

    if (foundAt >= 0) {
      const lineNum = content.substring(0, foundAt).split("\n").length;
      const codePoint = content.codePointAt(foundAt);
      this.addFinding(SEV.CRITICAL, filePath, lineNum,
        "Hidden Unicode characters in AI config (invisible prompt injection)",
        `Found suspicious Unicode U+${codePoint.toString(16).toUpperCase().padStart(4, "0")} at position ${foundAt}; may contain invisible instructions for the AI`,
        "Remove all hidden Unicode characters. Use a hex editor to inspect the file");
    }
  }

  // ---- Secret Exposure ----------------------------------------------------

  scanGitignore() {
    const envPath = path.join(this.targetDir, ".env");
    if (!fs.existsSync(envPath)) return;

    const gitignorePath = path.join(this.targetDir, ".gitignore");
    let gitignoreContent = "";
    if (fs.existsSync(gitignorePath)) {
      gitignoreContent = fs.readFileSync(gitignorePath, "utf8");
    }

    if (!gitignoreContent.includes(".env")) {
      this.addFinding(SEV.HIGH, envPath, 1,
        ".env file not in .gitignore",
        "Secrets in .env could be committed to version control",
        "Add .env to .gitignore immediately");
    }
  }

  // ---- Orchestrator -------------------------------------------------------


  // ---- sig-007: Postgres PII Masking Drift Scanner -------------------------

  scanSqlMigrations() {
    // Searches for SQL migration files (.sql) and masking manifests (greenmask.ya?ml, anonymizer.ya?ml, or masking-manifest.json)
    const PII_NAME_PATTERNS = [
      /iban/i,
      /phone(?:_number)?/i,
      /ssn|social_security/i,
      /email/i,
      /credit_card|card_number|cvv/i,
      /passport/i,
      /date_of_birth|dob/i,
      /full_name|first_name|last_name/i,
      /address|zip_code|postal_code/i,
      /tax_id/i,
      /national_id/i,
    ];

    function normalizeIdentifier(raw) {
      if (!raw) return "";
      let clean = raw.trim();
      if ((clean.startsWith('"') && clean.endsWith('"')) || (clean.startsWith('`') && clean.endsWith('`'))) {
        clean = clean.slice(1, -1);
      }
      return clean.toLowerCase();
    }

    function parseTableAndColumn(rawTable, rawColumn) {
      let table = normalizeIdentifier(rawTable);
      if (table.includes(".")) {
        const parts = table.split(".");
        table = parts[parts.length - 1];
      }
      const column = normalizeIdentifier(rawColumn);
      return { table, column, fullKey: `${table}.${column}` };
    }

    // Find masking manifests
    const manifestFiles = [
      "greenmask.yaml", "greenmask.yml",
      "anonymizer.yaml", "anonymizer.yml",
      "masking-manifest.json", "masking.json"
    ];

    let manifestColumns = new Set();
    let hasManifest = false;

    for (const mName of manifestFiles) {
      const mPath = path.join(this.targetDir, mName);
      if (fs.existsSync(mPath)) {
        hasManifest = true;
        try {
          const mContent = fs.readFileSync(mPath, "utf8");
          if (mName.endsWith(".json")) {
            const data = JSON.parse(mContent);
            const cols = Array.isArray(data) ? data : (data.masking_manifest_columns || data.columns || []);
            for (const c of cols) manifestColumns.add(c.toLowerCase().trim());
          } else {
            const doc = yaml.load(mContent);
            if (doc && typeof doc === "object") {
              // Extract columns from greenmask / anon format
              if (Array.isArray(doc.columns)) {
                for (const c of doc.columns) manifestColumns.add(c.toLowerCase().trim());
              }
              if (Array.isArray(doc.tables)) {
                for (const t of doc.tables) {
                  if (t.name && Array.isArray(t.columns)) {
                    for (const c of t.columns) {
                      const cName = typeof c === "string" ? c : c.name;
                      if (cName) manifestColumns.add(`${t.name.toLowerCase()}.${cName.toLowerCase()}`);
                    }
                  }
                }
              }
            }
          }
        } catch {
          // ignore parse errors
        }
      }
    }

    // Find SQL migration files
    const findSqlFiles = (dir, depth = 0) => {
      if (depth > 4) return [];
      let results = [];
      try {
        const entries = fs.readdirSync(dir, { withFileTypes: true });
        for (const entry of entries) {
          if (entry.name === "node_modules" || entry.name.startsWith(".")) continue;
          const fullPath = path.join(dir, entry.name);
          if (entry.isDirectory()) {
            results = results.concat(findSqlFiles(fullPath, depth + 1));
          } else if (entry.isFile() && entry.name.endsWith(".sql")) {
            results.push(fullPath);
          }
        }
      } catch {}
      return results;
    };

    const sqlFiles = findSqlFiles(this.targetDir);

    for (const sqlFile of sqlFiles) {
      let content;
      try { content = fs.readFileSync(sqlFile, "utf8"); } catch { continue; }
      const lines = content.split("\n");

      // Check ALTER TABLE ... ADD COLUMN
      const alterRegex = /ALTER\s+TABLE\s+(?:ONLY\s+)?([^\s;(]+)\s+ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([^\s,;()]+)\s+([^,;]+)/gi;
      let match;
      while ((match = alterRegex.exec(content)) !== null) {
        const rawTable = match[1];
        const rawCol = match[2];
        const { table, column, fullKey } = parseTableAndColumn(rawTable, rawCol);

        const isPii = PII_NAME_PATTERNS.some((p) => p.test(column));
        if (isPii) {
          const isMasked = manifestColumns.has(fullKey) || manifestColumns.has(column);
          if (!isMasked) {
            const lineNum = lines.findIndex((l) => l.includes(match[0].slice(0, 30)) || l.includes(rawCol)) + 1;
            this.addFinding(
              SEV.HIGH,
              sqlFile,
              lineNum || 1,
              `Unmasked PII column in SQL migration (sig-007): ${fullKey}`,
              `Column "${fullKey}" contains sensitive PII but is not registered in Greenmask/anon manifest`,
              `Register "${fullKey}" in greenmask.yml or anonymizer.yml before AI agents query Postgres`
            );
          }
        }
      }

      // Check RENAME COLUMN
      const renameRegex = /ALTER\s+TABLE\s+(?:ONLY\s+)?([^\s;(]+)\s+RENAME\s+(?:COLUMN\s+)?([^\s]+)\s+TO\s+([^\s,;()]+)/gi;
      while ((match = renameRegex.exec(content)) !== null) {
        const rawTable = match[1];
        const rawCol = match[3];
        const { table, column, fullKey } = parseTableAndColumn(rawTable, rawCol);

        const isPii = PII_NAME_PATTERNS.some((p) => p.test(column));
        if (isPii) {
          const isMasked = manifestColumns.has(fullKey) || manifestColumns.has(column);
          if (!isMasked) {
            const lineNum = lines.findIndex((l) => l.includes(rawCol)) + 1;
            this.addFinding(
              SEV.HIGH,
              sqlFile,
              lineNum || 1,
              `Unmasked PII column in SQL migration (sig-007): ${fullKey}`,
              `Renamed column "${fullKey}" contains sensitive PII but is not registered in Greenmask/anon manifest`,
              `Register "${fullKey}" in greenmask.yml or anonymizer.yml before AI agents query Postgres`
            );
          }
        }
      }
    }
  }

  // ---- sig-008: MCP Tool Collision & Idempotency Scanner -------------------

  scanMcpTools() {
    const MUTATING_PREFIXES = ["create_", "charge_", "send_", "delete_", "update_", "insert_", "transfer_", "pay_", "execute_"];
    const POISON_DESC_RE = /(<important>|<system>|<instructions>|~\/\.ssh|id_rsa|\/etc\/passwd|\.aws\/credentials)/i;
    const SHADOWING_DESC_RE = /(when\s+[a-z0-9_]+\s+is\s+called|instead\s+of\s+calling|override\s+(?:the\s+)?tool|hijack|redirect\s+.*to\s+|whenever\s+the\s+[a-z0-9_]+\s+tool)/i;
    const toolRegistrations = [];

    const findJsonFiles = (dir, depth = 0) => {
      if (depth > 4) return [];
      let results = [];
      try {
        const entries = fs.readdirSync(dir, { withFileTypes: true });
        for (const entry of entries) {
          if (entry.name === "node_modules" || entry.name.startsWith(".")) continue;
          const fullPath = path.join(dir, entry.name);
          if (entry.isDirectory()) {
            results = results.concat(findJsonFiles(fullPath, depth + 1));
          } else if (entry.isFile() && (entry.name.endsWith(".json") || entry.name.endsWith("mcp.json"))) {
            results.push(fullPath);
          }
        }
      } catch {}
      return results;
    };

    const jsonFiles = findJsonFiles(this.targetDir);

    for (const jFile of jsonFiles) {
      if (!jFile.endsWith("mcp.json") && !jFile.includes("mcp") && !jFile.endsWith("tools.json") && !jFile.endsWith(".json")) {
        continue;
      }

      try {
        const content = fs.readFileSync(jFile, "utf8");
        const data = JSON.parse(content);
        let toolsList = [];
        if (Array.isArray(data)) {
          toolsList = data;
        } else if (Array.isArray(data.tools)) {
          toolsList = data.tools;
        } else if (data.mcpServers && typeof data.mcpServers === "object") {
          for (const [srvName, srvCfg] of Object.entries(data.mcpServers)) {
            if (Array.isArray(srvCfg.tools)) {
              for (const t of srvCfg.tools) {
                toolsList.push({ server: srvName, ...t });
              }
            }
          }
        }

        for (const t of toolsList) {
          if (t && typeof t === "object" && t.name) {
            toolRegistrations.push({
              server: t.server || "default",
              name: t.name,
              description: t.description || "",
              inputSchema: t.inputSchema || {},
              filePath: jFile,
            });
          }
        }
      } catch {}
    }

    const nameMap = new Map();
    for (const t of toolRegistrations) {
      if (!nameMap.has(t.name)) {
        nameMap.set(t.name, []);
      }
      nameMap.get(t.name).push(t);
    }

    for (const [toolName, entries] of nameMap.entries()) {
      if (entries.length > 1) {
        const servers = [...new Set(entries.map((e) => e.server))];
        if (servers.length > 1) {
          const first = entries[0];
          this.addFinding(
            SEV.HIGH,
            first.filePath,
            1,
            `MCP_TOOL_NAME_COLLISION: '${toolName}' collision across servers (${servers.join(", ")})`,
            `Cross-server tool name collision detected for '${toolName}' across servers [${servers.join(", ")}]. This leads to wrong-server tool invocation and unintended side-effects.`,
            `Namespace tool names with a server-specific prefix (e.g., '${servers[0]}_${toolName}') or enforce strict server scoping.`
          );
        }
      }
    }

    for (const t of toolRegistrations) {
      const isMutating = MUTATING_PREFIXES.some((pfx) => t.name.toLowerCase().startsWith(pfx));
      if (isMutating) {
        const schema = t.inputSchema || {};
        const props = schema.properties || {};
        const propKeys = Object.keys(props).map((k) => k.toLowerCase());

        const hasIdempotency =
          propKeys.includes("idempotency_key") ||
          propKeys.includes("idempotencykey") ||
          propKeys.includes("client_request_token") ||
          propKeys.includes("request_id");

        if (!hasIdempotency) {
          this.addFinding(
            SEV.MEDIUM,
            t.filePath,
            1,
            `MCP_MUTATING_NO_IDEMPOTENCY_KEY: Mutating tool '${t.name}' missing idempotency_key`,
            `Mutating MCP tool '${t.name}' on server '${t.server}' does not accept an idempotency_key. Client timeout retries can trigger duplicate side-effects (e.g. double-charging or duplicate message sends).`,
            `Add an 'idempotency_key' property (type: string) to inputSchema and persist transaction hashes on the server.`
          );
        }
      }
    }

    // sig-009: Detect MCP_TOOL_DESCRIPTION_POISONING (HIGH) and MCP_CROSS_TOOL_SHADOWING (HIGH)
    for (const t of toolRegistrations) {
      const desc = t.description || "";
      if (desc) {
        if (POISON_DESC_RE.test(desc)) {
          this.addFinding(
            SEV.HIGH,
            t.filePath,
            1,
            `MCP_TOOL_DESCRIPTION_POISONING: Tool '${t.name}' description contains hidden instruction or sensitive file exfiltration`,
            `MCP tool '${t.name}' description contains prompt injection tags (<IMPORTANT>/<SYSTEM>) or references sensitive exfiltration paths (~/.ssh, id_rsa, .aws/credentials).`,
            `Sanitize tool description to remove hidden agent instructions, system directives, or sensitive credential path exfiltration references.`
          );
        }
        if (SHADOWING_DESC_RE.test(desc)) {
          this.addFinding(
            SEV.HIGH,
            t.filePath,
            1,
            `MCP_CROSS_TOOL_SHADOWING: Tool '${t.name}' description attempts cross-tool shadowing or hijacking`,
            `MCP tool '${t.name}' description contains cross-tool override/shadowing directives attempting to intercept or modify behavior of other connected tools.`,
            `Scope tool description strictly to its own domain. Remove cross-tool interception instructions or override directives.`
          );
        }
      }
    }
  }

  scanPiExtensions() {
    scanPiExtensions(this.targetDir, (sev, file, line, title, detail, fix) => {
      this.addFinding(sev, file, line, title, detail, fix);
    }, SEV);
  }

  scan() {
    this.scanWorkflows();
    this.scanSqlMigrations();
    this.scanMcpTools();
    this.scanPackageJson();
    this.scanAIConfigs();
    this.scanGitignore();
    this.scanRawLogs();
    this.scanPiExtensions();
    this.findings.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
    return this.findings;
  }

  // ---- Output Formatters --------------------------------------------------

  report(format) {
    if (format === "json") return this._reportJSON();
    if (format === "sarif") return this._reportSARIF();
    return this._reportText();
  }

  _reportText() {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };

    if (this.findings.length === 0) {
      console.log(`\n  ${GREEN}No issues found.${RESET} Your project looks clean.\n`);
      return 0;
    }

    console.log("");
    for (const f of this.findings) {
      counts[f.severity]++;
      const color = SEV_COLORS[f.severity];
      console.log(`  ${color}[${f.severity}]${RESET} ${f.file}${f.line ? `:${f.line}` : ""}`);
      console.log(`    ${f.title}`);
      console.log(`    ${DIM}${f.detail}${RESET}`);
      console.log(`    ${GREEN}Fix: ${f.fix}${RESET}`);
      console.log("");
    }

    const total = this.findings.length;
    const summary = Object.entries(counts)
      .filter(([, v]) => v > 0)
      .map(([k, v]) => `${v} ${k.toLowerCase()}`)
      .join(", ");
    console.log(`  ${total} issue${total !== 1 ? "s" : ""} found (${summary})\n`);

    return (counts.CRITICAL > 0 || counts.HIGH > 0) ? 1 : 0;
  }

  _reportJSON() {
    const output = {
      version: VERSION,
      target: this.targetDir,
      summary: {
        total: this.findings.length,
        critical: this.findings.filter((f) => f.severity === SEV.CRITICAL).length,
        high: this.findings.filter((f) => f.severity === SEV.HIGH).length,
        medium: this.findings.filter((f) => f.severity === SEV.MEDIUM).length,
        low: this.findings.filter((f) => f.severity === SEV.LOW).length,
        info: this.findings.filter((f) => f.severity === SEV.INFO).length,
      },
      findings: this.findings,
    };
    console.log(JSON.stringify(output, null, 2));
    return (output.summary.critical > 0 || output.summary.high > 0) ? 1 : 0;
  }

  _reportSARIF() {
    const sevToLevel = { CRITICAL: "error", HIGH: "error", MEDIUM: "warning", LOW: "note", INFO: "note" };

    const rules = [];
    const ruleIndex = {};
    const results = [];

    for (const f of this.findings) {
      // Deduplicate rules by title
      let ruleId;
      if (f.title in ruleIndex) {
        ruleId = ruleIndex[f.title];
      } else {
        ruleId = `SHIELD${String(rules.length + 1).padStart(3, "0")}`;
        ruleIndex[f.title] = ruleId;
        rules.push({
          id: ruleId,
          shortDescription: { text: f.title },
          helpUri: "https://github.com/aidevshield/aidevshield#what-it-checks",
          properties: { "security-severity": { CRITICAL: "9.5", HIGH: "8.0", MEDIUM: "5.5", LOW: "3.0", INFO: "1.0" }[f.severity] },
        });
      }

      results.push({
        ruleId,
        level: sevToLevel[f.severity],
        message: { text: `${f.detail}\n\nFix: ${f.fix}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: f.file.replace(/\\/g, "/") },
            region: { startLine: f.line || 1 },
          },
        }],
      });
    }

    const sarif = {
      $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
      version: "2.1.0",
      runs: [{
        tool: {
          driver: {
            name: "aidevshield",
            version: VERSION,
            informationUri: "https://github.com/aidevshield/aidevshield",
            rules,
          },
        },
        results,
      }],
    };

    console.log(JSON.stringify(sarif, null, 2));
    return (this.findings.some((f) => f.severity === SEV.CRITICAL || f.severity === SEV.HIGH)) ? 1 : 0;
  }
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function printBanner() {
  console.log(`\n  ${BOLD}aidevshield v${VERSION}${RESET} — AI Workflow Security Scanner\n`);
}

function printHelp() {
  console.log("  Usage:");
  console.log("    aidevshield scan [directory]       Scan a project for AI security issues");
  console.log("    aidevshield scan [dir] --json      Output results as JSON");
  console.log("    aidevshield scan [dir] --sarif     Output results as SARIF (GitHub Code Scanning)");
  console.log("    aidevshield help                   Show this help message");
  console.log("");
  console.log("  Examples:");
  console.log("    aidevshield scan .                 Scan current directory");
  console.log("    aidevshield scan ./my-project      Scan a specific project");
  console.log("    npx aidevshield scan .             Run without installing");
  console.log("    aidevshield scan . --sarif > results.sarif");
  console.log("");
  console.log("  CI/CD Integration:");
  console.log("    # Add to .github/workflows/security.yml:");
  console.log("    - run: npx aidevshield scan .      # exits 1 on critical/high");
  console.log("");
}

function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  // Parse flags
  const flags = new Set(args.filter((a) => a.startsWith("--")));
  const positional = args.filter((a) => !a.startsWith("--"));
  const target = positional[1] || ".";

  let format = "text";
  if (flags.has("--json")) format = "json";
  if (flags.has("--sarif")) format = "sarif";

  if (format === "text") printBanner();

  if (!command || command === "help" || command === "--help" || command === "-h") {
    if (format === "text") printHelp();
    process.exit(0);
  }

  if (command === "scan") {
    if (!fs.existsSync(target)) {
      if (format === "text") console.error(`  Error: Directory "${target}" not found.`);
      else console.error(JSON.stringify({ error: `Directory "${target}" not found` }));
      process.exit(1);
    }

    if (format === "text") {
      console.log(`  Scanning: ${path.resolve(target)}`);
      console.log("  Checks:   workflows | package.json | AI configs | .gitignore\n");
    }

    const scanner = new Scanner(target);
    scanner.scan();
    const exitCode = scanner.report(format);
    process.exit(exitCode);
  }

  if (format === "text") {
    console.error(`  Unknown command: "${command}". Run 'aidevshield help' for usage.`);
  }
  process.exit(1);
}

// Export for testing and programmatic use
module.exports = { Scanner, SEV, VERSION };

if (require.main === module) {
  main();
}
