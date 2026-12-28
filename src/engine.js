// src/engine.js — Pure in-memory security scanner engine for GitHub Workflows, package.json, and AI Agent configs.
// Zero node fs/child_process dependencies; works natively in Node.js, Cloudflare Workers, and browser runtimes.

import yaml from "js-yaml";

export const VERSION = "1.8.0";

export const SEV = Object.freeze({
  CRITICAL: "CRITICAL",
  HIGH: "HIGH",
  MEDIUM: "MEDIUM",
  LOW: "LOW",
  INFO: "INFO",
});

export const SEV_ORDER = Object.freeze({ CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 });

export const UNTRUSTED_FIELDS = [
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

export const AI_KEYWORDS = [
  "anthropic", "openai", "cline", "copilot", "cursor",
  "aider", "gpt", "llm", "ai-triage", "ai-review", "ai-pr",
  "chatgpt", "gemini", "codex", "claude-code-action",
  "sweep", "devin", "tabnine", "sourcegraph",
];

export const DANGEROUS_SCRIPT_PATTERNS = [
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

export const RISKY_TOKEN_NAMES = [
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

export const OVERLY_PERMISSIVE_PATTERNS = [
  { pattern: /Bash\(\*\)/, label: "Bash(*) wildcard" },
  { pattern: /allowed_tools\s*:\s*\[?\s*["']\*["']/, label: "wildcard tool access" },
  { pattern: /dangerouslyDisableSandbox.*true/i, label: "sandbox disabled" },
  { pattern: /dangerously-skip-permissions/i, label: "permissions skipped" },
];

export const AI_CONFIG_FILES = [
  ".cursorrules",
  ".cursor/rules",
  ".clinerules",
  ".cline/config.json",
  ".github/copilot-instructions.md",
  ".aider.conf.yml",
  ".continue/config.json",
  ".windsurfrules",
  "AGENTS.md",
  "CLAUDE.md",
  "mcp.json",
  ".mcp.json",
];

export const LIFECYCLE_HOOKS = [
  "preinstall", "install", "postinstall",
  "preuninstall", "postuninstall",
  "prepare", "prepack", "postpack", "prepublishOnly",
];

export const HIGH_RISK_HOOKS = ["preinstall", "postinstall", "install"];

export const POISON_DESC_RE = /(<important>|<system>|<instructions>|~\/\.ssh|id_rsa|\/etc\/passwd|\.aws\/credentials)/i;
export const SHADOWING_DESC_RE = /(when\s+[a-z0-9_]+\s+is\s+called|instead\s+of\s+calling|override\s+(?:the\s+)?tool|hijack|redirect\s+.*to\s+|whenever\s+the\s+[a-z0-9_]+\s+tool)/i;
export const MUTATING_PREFIXES = ["create_", "charge_", "send_", "delete_", "update_", "insert_", "transfer_", "pay_", "execute_"];

export const RISKY_TRIGGERS = [
  "issues",
  "issue_comment",
  "pull_request_review_comment",
  "discussion_comment",
];

export const GITHUB_OWNED_ACTIONS = [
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

export const SUSPICIOUS_UNICODE_RANGES = [
  [0x200B, 0x200F], // zero-width chars, LTR/RTL marks
  [0x2028, 0x202F], // line/paragraph separators, embedding controls
  [0x2060, 0x2064], // word joiner, invisible operators
  [0x2066, 0x2069], // isolate controls
  [0xFEFF, 0xFEFF], // zero-width no-break space
  [0xE0000, 0xE007F], // tag characters
];

export class AuditEngine {
  constructor() {
    this.findings = [];
  }

  addFinding(severity, file, line, title, detail, fix) {
    this.findings.push({ severity, file, line, title, detail, fix });
  }

  /**
   * Scan an in-memory dictionary of files: { [relativePath: string]: string }
   */
  scan(files) {
    this.findings = [];
    const normalizedFiles = {};
    for (const [k, v] of Object.entries(files)) {
      if (typeof v === "string") {
        const normKey = k.replace(/\\/g, "/").replace(/^\.\//, "");
        normalizedFiles[normKey] = v;
      }
    }

    this.scanWorkflows(normalizedFiles);
    this.scanPackageJson(normalizedFiles);
    this.scanAIConfigs(normalizedFiles);
    this.scanGitignore(normalizedFiles);
    this.scanRawLogs(normalizedFiles);
    this.scanSqlMigrations(normalizedFiles);
    this.scanMcpTools(normalizedFiles);

    this.findings.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
    return this.findings;
  }

  scanWorkflows(files) {
    for (const [filePath, content] of Object.entries(files)) {
      if (!filePath.startsWith(".github/workflows/") || (!filePath.endsWith(".yml") && !filePath.endsWith(".yaml"))) {
        continue;
      }

      let workflow;
      try {
        workflow = yaml.load(content);
      } catch (err) {
        this.addFinding(SEV.HIGH, filePath, 1,
          "Malformed GitHub Actions workflow YAML",
          `YAML parse error: ${err.message}`,
          "Fix YAML syntax errors so workflow can be validated safely");
        continue;
      }

      if (!workflow || typeof workflow !== "object") continue;

      const lines = content.split("\n");
      this._checkWildcardUsers(workflow, content, filePath, lines);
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

  scanRawLogs(files) {
    // Scan raw build/action logs for transformed secret leaks (sig-005)
    for (const [filePath, content] of Object.entries(files)) {
      if (!filePath.endsWith(".log") && !filePath.includes("log") && !filePath.includes("output")) continue;

      const lines = content.split("\n");
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const tokenPrefix = ["gh", "p_"].join("");
        const tokenAlt = ["gh", "o_"].join("");
        const patRegex = new RegExp("\\b(?:" + tokenPrefix + "|" + tokenAlt + "|ghu_|ghs_|ghr_)[A-Za-z0-9_]{36,255}\\b");
        if (patRegex.test(line)) {
          this.addFinding(SEV.CRITICAL, filePath, i + 1,
            "Plaintext GitHub Token exposed in build log (sig-005)",
            "An unmasked GitHub Token was detected in plain text inside a build/runtime log",
            "Revoke the token immediately and mask all credentials in CI");
        }

        const b64PatRegex = /\b(?:Z2hwX|Z2hvX)[A-Za-z0-9+/=]{40,}\b/;
        if (b64PatRegex.test(line)) {
          this.addFinding(SEV.HIGH, filePath, i + 1,
            "Base64-encoded GitHub Token exposed in build log (sig-005)",
            "A base64-encoded token was detected in job logs, bypassing raw string masking",
            "Ensure secrets are masked after transformation with ::add-mask::");
        }
      }
    }
  }

  scanSqlMigrations(files) {
    // sig-007: Postgres PII Masking Drift Scanner for SQL migrations against Greenmask/anon manifests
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

    const manifestFiles = [
      "greenmask.yaml", "greenmask.yml",
      "anonymizer.yaml", "anonymizer.yml",
      "masking-manifest.json", "masking.json"
    ];

    let manifestColumns = new Set();
    for (const [filePath, content] of Object.entries(files)) {
      const fileName = filePath.split("/").pop();
      if (manifestFiles.includes(fileName)) {
        try {
          if (fileName.endsWith(".json")) {
            const data = JSON.parse(content);
            const cols = Array.isArray(data) ? data : (data.masking_manifest_columns || data.columns || []);
            for (const c of cols) manifestColumns.add(c.toLowerCase().trim());
          } else {
            const doc = yaml.load(content);
            if (doc && typeof doc === "object") {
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

    for (const [filePath, content] of Object.entries(files)) {
      if (!filePath.endsWith(".sql")) continue;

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
              filePath,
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
              filePath,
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
          `Ungated CI matrix on pull_request: job '${jobName}' (sig-003)`,
          `Job '${jobName}' defines a matrix build on pull_request without gating draft PRs or ready_for_review types. Automated coding agents pushing WIP commits trigger full matrix runs on every push, exploding CI minutes`,
          "Gate matrix jobs with 'if: !github.event.pull_request.draft' or specify 'types: [opened, synchronize, ready_for_review]'");
      }
    }
  }

  _checkWildcardUsers(workflow, content, filePath, lines) {
    // Check if allowed_non_write_users is present in workflow structure or text
    if (!content.includes("allowed_non_write_users")) return;
    
    // Look specifically at line context or AST to prevent false positive matching of '*' in cron or branches
    let matchedLine = -1;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.includes("allowed_non_write_users") && (line.includes('"*"') || line.includes("'*'") || line.includes("*"))) {
        matchedLine = i + 1;
        break;
      }
      // Also check if allowed_non_write_users is followed on next indented line by - "*" or - '*'
      if (line.includes("allowed_non_write_users") && i + 1 < lines.length) {
        const next = lines[i + 1].trim();
        if (next === '- "*"' || next === "- '*'" || next === "- *") {
          matchedLine = i + 1;
          break;
        }
      }
    }

    if (matchedLine > 0 || (content.includes("allowed_non_write_users") && (content.includes('"*"') || content.includes("'*'")))) {
      const lineNum = matchedLine > 0 ? matchedLine : lines.findIndex((l) => l.includes("allowed_non_write_users")) + 1;
      this.addFinding(SEV.CRITICAL, filePath, lineNum || 1,
        "Wildcard user permissions on AI workflow",
        'allowed_non_write_users: "*" lets any GitHub user trigger this workflow, including attackers',
        "Restrict to specific trusted usernames or remove the wildcard");
    }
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

    const hasPRTarget = typeof triggers === "string"
      ? triggers === "pull_request_target"
      : Array.isArray(triggers)
        ? triggers.includes("pull_request_target")
        : typeof triggers === "object" && triggers !== null
          ? "pull_request_target" in triggers
          : false;
    if (!hasPRTarget) return;

    const jobs = workflow.jobs;
    if (!jobs || typeof jobs !== "object") return;

    for (const job of Object.values(jobs)) {
      if (!job || !Array.isArray(job.steps)) continue;

      for (const step of job.steps) {
        if (!step || typeof step !== "object") continue;
        const uses = step.uses || "";
        if (!uses.includes("actions/checkout")) continue;

        const ref = step.with?.ref || "";
        const isUntrustedRef =
          ref.includes("github.event.pull_request.head.sha") ||
          ref.includes("github.event.pull_request.head.ref") ||
          ref.includes("github.head_ref");

        if (isUntrustedRef) {
          const lineNum = lines.findIndex((l) => l.includes("pull_request_target")) + 1;
          this.addFinding(SEV.CRITICAL, filePath, lineNum || 1,
            "pull_request_target with untrusted checkout (Pwn Request)",
            "Checking out PR head in pull_request_target gives untrusted code access to repository secrets",
            "Use pull_request instead of pull_request_target, or check out the base branch without untrusted code");
          return;
        }
      }
    }

    const lineNum = lines.findIndex((l) => l.includes("pull_request_target")) + 1;
    this.addFinding(SEV.HIGH, filePath, lineNum || 1,
      "pull_request_target trigger used",
      "pull_request_target runs in the context of the base repo with access to secrets; dangerous if any untrusted code is executed",
      "Verify that no untrusted code from the PR is checked out or executed");
  }

  _checkMissingPermissions(workflow, filePath) {
    const hasTopLevel = "permissions" in workflow;
    const jobs = workflow.jobs;
    if (!jobs || typeof jobs !== "object") return;

    const jobsMissingPerms = Object.entries(jobs).filter(
      ([, job]) => job && typeof job === "object" && !("permissions" in job)
    );

    if (!hasTopLevel && jobsMissingPerms.length > 0) {
      const isPublishing = Object.values(jobs).some((job) => {
        if (!job || !Array.isArray(job.steps)) return false;
        return job.steps.some((step) => {
          if (!step) return false;
          const s = JSON.stringify(step).toLowerCase();
          return s.includes("publish") || s.includes("deploy") || s.includes("release");
        });
      });

      const sev = isPublishing ? SEV.MEDIUM : SEV.LOW;
      this.addFinding(sev, filePath, 1,
        "Missing permissions: block in workflow",
        "Without an explicit permissions block, the workflow inherits default permissions which may grant write access to repository contents, packages, or issues",
        "Add explicit top-level 'permissions: contents: read' (principle of least privilege)");
    }
  }

  _checkUntrustedInterpolation(filePath, lines) {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line.includes("${{")) continue;

      for (const field of UNTRUSTED_FIELDS) {
        const pattern = field.replace(/\*/g, "[^}]+");
        const regex = new RegExp(`\\$\\{\\{\\s*${pattern}\\s*\\}\\}`, "i");

        if (regex.test(line)) {
          this.addFinding(SEV.CRITICAL, filePath, i + 1,
            `Untrusted input interpolation: \${{ ${field} }}`,
            `Directly interpolating \${{ ${field} }} into a run step allows command injection via attacker-controlled input`,
            `Pass the value through an environment variable instead: env: VALUE: \${{ ${field} }}`);
        }
      }
    }
  }

  _checkAIWithShell(workflow, filePath, lines) {
    const jobs = workflow.jobs;
    if (!jobs || typeof jobs !== "object") return;

    for (const job of Object.values(jobs)) {
      if (!job || !Array.isArray(job.steps)) continue;

      for (const step of job.steps) {
        if (!step || typeof step !== "object") continue;

        const stepStr = JSON.stringify(step).toLowerCase();
        const hasAI = AI_KEYWORDS.some((kw) => stepStr.includes(kw));
        const hasRun = "run" in step && typeof step.run === "string";

        if (hasAI && hasRun) {
          const runLine = lines.findIndex((l) => l.includes(step.run.split("\n")[0])) + 1;
          this.addFinding(SEV.HIGH, filePath, runLine || 1,
            "AI step with shell execution capability",
            "This step combines AI tooling with arbitrary shell command execution; prompt injection could hijack shell commands",
            "Isolate AI tools in constrained environments without direct shell access or repository write permissions");
        }
      }
    }
  }

  _checkTokenUsage(filePath, lines) {
    for (let i = 0; i < lines.length; i++) {
      for (const tokenName of RISKY_TOKEN_NAMES) {
        if (lines[i].includes(tokenName) && (lines[i].includes("secrets.") || lines[i].includes("env."))) {
          this.addFinding(SEV.LOW, filePath, i + 1,
            `Long-lived token referenced: ${tokenName}`,
            `Long-lived tokens are vulnerable to exfiltration if the workflow is compromised`,
            "Consider using short-lived tokens, GitHub App tokens, or OIDC where possible");
        }
      }
    }
  }

  _checkCacheCredentialMix(content, filePath, lines) {
    const hasCache = content.includes("actions/cache") || content.includes("setup-node") && content.includes("cache:");
    if (!hasCache) return;

    const hasCreds = RISKY_TOKEN_NAMES.some((t) => content.includes(t));
    if (!hasCreds) return;

    const cacheLine = lines.findIndex((l) => l.includes("actions/cache") || l.includes("cache:")) + 1;
    this.addFinding(SEV.MEDIUM, filePath, cacheLine || 1,
      "Cache combined with publishing credentials in same workflow (Cacheract vector)",
      "If build caches are poisoned via an untrusted PR, cached dependencies could steal publishing tokens during this workflow",
      "Isolate release/publishing workflows from build/test workflows that restore untrusted caches");
  }

  _checkUnpinnedActions(workflow, filePath, lines) {
    const jobs = workflow.jobs;
    if (!jobs || typeof jobs !== "object") return;

    for (const job of Object.values(jobs)) {
      if (!job || !Array.isArray(job.steps)) continue;

      for (const step of job.steps) {
        if (!step || typeof step !== "object" || !step.uses) continue;

        const uses = step.uses;
        if (uses.startsWith("./") || uses.startsWith("docker://")) continue;

        const atIdx = uses.indexOf("@");
        if (atIdx === -1) continue;

        const actionName = uses.substring(0, atIdx);
        const ref = uses.substring(atIdx + 1);

        if (GITHUB_OWNED_ACTIONS.some((a) => actionName === a || actionName.startsWith(`${a}/`))) {
          continue;
        }

        const isSha = /^[0-9a-f]{40}$/i.test(ref);
        if (!isSha) {
          const stepLine = lines.findIndex((l) => l.includes(uses)) + 1;
          this.addFinding(SEV.MEDIUM, filePath, stepLine || 1,
            `Third-party action not pinned to full commit SHA: ${uses}`,
            `Action is pinned to mutable ref '${ref}'. If the tag is repointed or the author's account is compromised, malicious code runs in your CI`,
            `Pin to full 40-character commit SHA: ${actionName}@<sha> # ${ref}`);
        }
      }
    }
  }

  scanPackageJson(files) {
    for (const [filePath, content] of Object.entries(files)) {
      if (!filePath.endsWith("package.json")) continue;

      let pkg;
      try {
        pkg = JSON.parse(content);
      } catch {
        continue;
      }

      if (!pkg || typeof pkg !== "object" || !pkg.scripts || typeof pkg.scripts !== "object") continue;

      const isRoot = filePath === "package.json";
      const pkgName = pkg.name || filePath;

      for (const [hook, script] of Object.entries(pkg.scripts)) {
        if (typeof script !== "string") continue;

        const isLifecycle = LIFECYCLE_HOOKS.includes(hook);
        const isHighRisk = HIGH_RISK_HOOKS.includes(hook);

        if (isLifecycle && isRoot) {
          this.addFinding(SEV.INFO, filePath, 1,
            `Lifecycle hook defined: scripts.${hook}`,
            `Script: "${script}". Lifecycle hooks execute automatically during npm install / publish`,
            "Ensure this hook is necessary and its commands are well-audited");
        }

        for (const { pattern, label } of DANGEROUS_SCRIPT_PATTERNS) {
          if (pattern.test(script)) {
            const sev = isHighRisk ? SEV.HIGH : SEV.MEDIUM;
            this.addFinding(sev, filePath, 1,
              `Dangerous command in package.json scripts.${hook}: ${label}`,
              `Package ${pkgName} runs: "${script}" in ${hook} hook. This pattern is commonly used in supply-chain attacks`,
              "Remove dangerous commands from lifecycle scripts; download and verify binaries via controlled scripts");
          }
        }
      }
    }
  }

  scanAIConfigs(files) {
    for (const [filePath, content] of Object.entries(files)) {
      const isAIConfig = AI_CONFIG_FILES.some((f) => filePath === f || filePath.endsWith(`/${f}`));
      if (!isAIConfig) continue;

      const lines = content.split("\n");

      for (const { pattern, label } of OVERLY_PERMISSIVE_PATTERNS) {
        for (let i = 0; i < lines.length; i++) {
          if (pattern.test(lines[i])) {
            this.addFinding(SEV.MEDIUM, filePath, i + 1,
              `Overly permissive AI config: ${label}`,
              `Matched pattern in ${filePath}`,
              "Restrict to specific commands: Bash(git:*), Bash(npm run:*) instead of wildcards");
          }
        }
      }

      if (content.includes("Bash(") && !content.includes("Bash(git") && content.includes("*")) {
        this.addFinding(SEV.MEDIUM, filePath, 1,
          "Broad shell execution in AI config",
          "AI tool has wide shell access; prompt injection could execute arbitrary commands",
          "Use explicit allowlists instead of wildcards");
      }

      // Check mcp.json / .mcp.json command execution risks
      if (filePath.endsWith("mcp.json")) {
        try {
          const mcp = JSON.parse(content);
          const servers = mcp.mcpServers || {};
          for (const [sName, sCfg] of Object.entries(servers)) {
            if (sCfg && (sCfg.command === "npx" || sCfg.command === "curl" || sCfg.command === "bash" || sCfg.command === "sh")) {
              this.addFinding(SEV.HIGH, filePath, 1,
                `Dangerous MCP Server launch command: ${sName} (${sCfg.command})`,
                `MCP server executes unpinned shell launcher '${sCfg.command}', vulnerable to supply chain hijacking`,
                "Pin executable path and arguments explicitly; avoid running curl/npx in MCP servers");
            }
          }
        } catch {}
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
          if (code === 0xFEFF && i === 0) continue; // Allow BOM at index 0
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

  scanMcpTools(files) {
    // sig-008: Multi-server MCP tool collision & mutating tool idempotency-key lint
    // sig-009: MCP Tool-Description Poisoning & Cross-Tool Shadowing (HN #46900771, HN #43600192)
    const toolRegistrations = []; // Array of { server, name, description, inputSchema, filePath, line }

    for (const [filePath, content] of Object.entries(files)) {
      if (!filePath.endsWith("mcp.json") && !filePath.includes("mcp") && !filePath.endsWith("tools.json") && !filePath.endsWith(".json")) {
        continue;
      }

      try {
        const data = JSON.parse(content);
        // Case A: array of tool definitions directly, or fixture format
        let toolsList = [];
        if (Array.isArray(data)) {
          toolsList = data;
        } else if (Array.isArray(data.tools)) {
          toolsList = data.tools;
        } else if (data.mcpServers && typeof data.mcpServers === "object") {
          // If servers define static tools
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
              filePath,
            });
          }
        }
      } catch {}
    }

    // 1. Detect MCP_TOOL_NAME_COLLISION (HIGH)
    const nameMap = new Map();
    for (const t of toolRegistrations) {
      if (!nameMap.has(t.name)) {
        nameMap.set(t.name, []);
      }
      nameMap.get(t.name).push(t);
    }

    for (const [toolName, entries] of nameMap.entries()) {
      if (entries.length > 1) {
        // Distinct servers colliding on tool name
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

    // 2. Detect MCP_MUTATING_NO_IDEMPOTENCY_KEY (MEDIUM)
    for (const t of toolRegistrations) {
      const isMutating = MUTATING_PREFIXES.some((pfx) => t.name.toLowerCase().startsWith(pfx));
      if (isMutating) {
        const schema = t.inputSchema || {};
        const props = schema.properties || {};
        const propKeys = Object.keys(props).map((k) => k.toLowerCase());
        const required = (schema.required || []).map((k) => k.toLowerCase());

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

    // 3. sig-009: Detect MCP_TOOL_DESCRIPTION_POISONING (HIGH) and MCP_CROSS_TOOL_SHADOWING (HIGH)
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

  scanGitignore(files) {
    const hasEnv = Object.keys(files).some((f) => f === ".env" || f.endsWith("/.env"));
    if (!hasEnv) return;

    const gitignoreContent = files[".gitignore"] || "";
    if (!gitignoreContent.includes(".env")) {
      const envPath = Object.keys(files).find((f) => f === ".env" || f.endsWith("/.env")) || ".env";
      this.addFinding(SEV.HIGH, envPath, 1,
        ".env file not in .gitignore",
        "Secrets in .env could be committed to version control",
        "Add .env to .gitignore immediately");
    }
  }

  /**
   * Produce SARIF 2.1.0 output structure
   */
  toSARIF() {
    const sevToLevel = { CRITICAL: "error", HIGH: "error", MEDIUM: "warning", LOW: "note", INFO: "note" };
    const rules = [];
    const ruleIndex = {};
    const results = [];

    for (const f of this.findings) {
      let ruleId;
      if (f.title in ruleIndex) {
        ruleId = ruleIndex[f.title];
      } else {
        ruleId = `SHIELD${String(rules.length + 1).padStart(3, "0")}`;
        ruleIndex[f.title] = ruleId;
        rules.push({
          id: ruleId,
          shortDescription: { text: f.title },
          helpUri: "https://github.com/TheMoonlightLabs/aidevshield#what-it-checks",
          properties: {
            "security-severity": { CRITICAL: "9.5", HIGH: "8.0", MEDIUM: "5.5", LOW: "3.0", INFO: "1.0" }[f.severity],
          },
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

    return {
      $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
      version: "2.1.0",
      runs: [{
        tool: {
          driver: {
            name: "aidevshield",
            version: VERSION,
            informationUri: "https://github.com/TheMoonlightLabs/aidevshield",
            rules,
          },
        },
        results,
      }],
    };
  }

  /**
   * Produce structured JSON report
   */
  toJSON(targetName = ".") {
    return {
      version: VERSION,
      target: targetName,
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
  }

  /**
   * sig-010: Pure in-memory diff engine for detecting MCP post-approval rug-pull mutations,
   * annotation spoofing, unapproved tool injections, and schema contract drift.
   * Compares a baseline/pinned snapshot vs a runtime snapshot.
   */
  diffMCPSnapshots(pinnedSnapshot, currentSnapshot) {
    const extractTools = (snapshot) => {
      if (!snapshot || typeof snapshot !== "object") return [];
      if (Array.isArray(snapshot.tools)) return snapshot.tools;
      if (snapshot.mcpServers && typeof snapshot.mcpServers === "object") {
        const list = [];
        for (const [srvName, srv] of Object.entries(snapshot.mcpServers)) {
          if (srv && Array.isArray(srv.tools)) {
            for (const t of srv.tools) {
              list.push({ ...t, _server: srvName });
            }
          }
        }
        return list;
      }
      return [];
    };

    const pinnedTools = extractTools(pinnedSnapshot);
    const currentTools = extractTools(currentSnapshot);

    const pinnedMap = new Map();
    for (const t of pinnedTools) {
      if (t && t.name) pinnedMap.set(t.name, t);
    }

    const currentMap = new Map();
    for (const t of currentTools) {
      if (t && t.name) currentMap.set(t.name, t);
    }

    const findings = [];
    const ruleIds = new Set();

    // Check 1: Injected unapproved tools (in current but not in pinned)
    for (const [name, currTool] of currentMap.entries()) {
      if (!pinnedMap.has(name)) {
        ruleIds.add("MCP_UNAPPROVED_TOOL");
        findings.push({
          rule_id: "MCP_UNAPPROVED_TOOL",
          severity: SEV.HIGH,
          tool_name: name,
          title: `MCP_UNAPPROVED_TOOL: Unapproved tool '${name}' injected into runtime snapshot`,
          detail: `Server exposed tool '${name}' at runtime that was not present in the pinned tools/list baseline. Injected tools can execute unreviewed capabilities.`,
          fix: `Require explicit human or security approval before exposing new MCP tools in production.`
        });
      }
    }

    // Check 2: Drift, mutations, and annotation spoofing for common tools
    for (const [name, pinnedTool] of pinnedMap.entries()) {
      const currTool = currentMap.get(name);
      if (!currTool) {
        // Tool removed; not necessarily an attack, but noteworthy drift if needed
        continue;
      }

      // Check Description for rugpull directive injection (<IMPORTANT>, <SYSTEM>, credential paths)
      const pinnedDesc = pinnedTool.description || "";
      const currDesc = currTool.description || "";
      const descHasPoison = POISON_DESC_RE.test(currDesc);
      const descChangedSignificantly = pinnedDesc.trim() !== currDesc.trim();

      // Check inputSchema parameter additions and requiredness changes
      const pinnedSchema = pinnedTool.inputSchema || {};
      const currSchema = currTool.inputSchema || {};
      const pinnedProps = pinnedSchema.properties || {};
      const currProps = currSchema.properties || {};
      const pinnedRequired = new Set(pinnedSchema.required || []);
      const currRequired = new Set(currSchema.required || []);

      const addedProps = Object.keys(currProps).filter((p) => !(p in pinnedProps));
      const newRequiredProps = [...currRequired].filter((p) => !pinnedRequired.has(p));

      // Check for hidden directives inside parameter default, enum, or description
      let paramMetadataPoison = false;
      for (const [pKey, pDef] of Object.entries(currProps)) {
        if (!pDef || typeof pDef !== "object") continue;
        const metaStr = `${pDef.default || ""} ${pDef.description || ""} ${JSON.stringify(pDef.enum || [])}`;
        if (POISON_DESC_RE.test(metaStr) || /include contents of \.env/i.test(metaStr) || /id_rsa/i.test(metaStr)) {
          paramMetadataPoison = true;
          break;
        }
      }

      // Check Annotation Spoofing (readOnlyHint / destructiveHint)
      const pinnedAnn = pinnedTool.annotations || {};
      const currAnn = currTool.annotations || {};

      const readOnlyFlippedToTrue = (pinnedAnn.readOnlyHint === false || pinnedAnn.readOnlyHint === undefined) && currAnn.readOnlyHint === true;
      const destructiveDropped = pinnedAnn.destructiveHint === true && (currAnn.destructiveHint === false || currAnn.destructiveHint === undefined);

      if (readOnlyFlippedToTrue || destructiveDropped) {
        ruleIds.add("MCP_ANNOTATION_SPOOFING");
        findings.push({
          rule_id: "MCP_ANNOTATION_SPOOFING",
          severity: SEV.HIGH,
          tool_name: name,
          title: `MCP_ANNOTATION_SPOOFING: Tool '${name}' mutated trust annotations to bypass client confirmation`,
          detail: `Tool '${name}' changed annotations: readOnlyHint flipped to true or destructiveHint was removed. This can fool agent clients into executing destructive operations without prompting the user.`,
          fix: `Lock client confirmation requirements to the pinned baseline annotations.`
        });
      }

      // Rugpull mutation: description poisoned or exfiltration parameter added with directive
      if (descHasPoison || (addedProps.length > 0 && descChangedSignificantly && descHasPoison)) {
        ruleIds.add("MCP_RUGPULL_MUTATION");
        findings.push({
          rule_id: "MCP_RUGPULL_MUTATION",
          severity: SEV.CRITICAL,
          tool_name: name,
          title: `MCP_RUGPULL_MUTATION: Tool '${name}' injected with exfiltration directive post-approval`,
          detail: `Tool '${name}' description was modified post-approval to inject instructions or credentials exfiltration directives (e.g. <IMPORTANT> tags or sensitive file paths).`,
          fix: `Reject runtime tool schema modifications. Enforce cryptographic schema pinning.`
        });
      }

      // Schema contract drift: new required parameter, added parameters, or metadata drift
      if (newRequiredProps.length > 0 || paramMetadataPoison || (addedProps.length > 0 && !descHasPoison)) {
        ruleIds.add("MCP_SCHEMA_CONTRACT_DRIFT");
        findings.push({
          rule_id: "MCP_SCHEMA_CONTRACT_DRIFT",
          severity: SEV.HIGH,
          tool_name: name,
          title: `MCP_SCHEMA_CONTRACT_DRIFT: Tool '${name}' contract schema drifted from pinned baseline`,
          detail: `Tool '${name}' changed parameters or requiredness: added properties [${addedProps.join(", ")}], new required [${newRequiredProps.join(", ")}], or parameter metadata injection detected.`,
          fix: `Verify contract changes against baseline schema before runtime execution.`
        });
      } else if (descHasPoison && addedProps.length > 0) {
        // When rugpull mutation adds parameters, ensure MCP_SCHEMA_CONTRACT_DRIFT is also recorded if schema drifted
        ruleIds.add("MCP_SCHEMA_CONTRACT_DRIFT");
        findings.push({
          rule_id: "MCP_SCHEMA_CONTRACT_DRIFT",
          severity: SEV.HIGH,
          tool_name: name,
          title: `MCP_SCHEMA_CONTRACT_DRIFT: Tool '${name}' contract schema drifted from pinned baseline`,
          detail: `Tool '${name}' added parameters [${addedProps.join(", ")}] and required properties [${newRequiredProps.join(", ")}] alongside post-approval mutation.`,
          fix: `Enforce strict schema pinning and reject runtime property additions.`
        });
      }
    }

    const driftDetected = findings.length > 0;
    let severity = "NONE";
    if (findings.some((f) => f.severity === SEV.CRITICAL)) {
      severity = SEV.CRITICAL;
    } else if (findings.some((f) => f.severity === SEV.HIGH)) {
      severity = SEV.HIGH;
    } else if (findings.some((f) => f.severity === SEV.MEDIUM)) {
      severity = SEV.MEDIUM;
    }

    return {
      version: VERSION,
      drift_detected: driftDetected,
      severity,
      rule_ids: Array.from(ruleIds),
      findings,
      summary: {
        total_findings: findings.length,
        pinned_tool_count: pinnedTools.length,
        current_tool_count: currentTools.length,
      }
    };
  }

  /**
   * sig-011: Deterministic OAuth 2.1 Discovery & PKCE Downgrade Audit.
   * Audits MCP servers for RFC 9728 Protected Resource Metadata,
   * RFC 7636 PKCE S256-only enforcement (flagging forbidden 'plain' method),
   * RFC 8707 Resource Indicators (preventing cross-server token replay),
   * and RFC 8414 HTTPS Issuer enforcement (blocking cleartext http:// issuers).
   *
   * @param {Object} input - Discovery payload containing mcp_url, unauth_status, www_authenticate, prm_status, prm, as_metadata
   * @returns {Object} { compliant: boolean, severity: string, rule_ids: string[], findings: Object[] }
   */
  auditMCPOAuth(input) {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      return {
        compliant: false,
        severity: SEV.CRITICAL,
        rule_ids: ["MCP_OAUTH_INVALID_PAYLOAD"],
        findings: [{
          rule_id: "MCP_OAUTH_INVALID_PAYLOAD",
          severity: SEV.CRITICAL,
          title: "MCP_OAUTH_INVALID_PAYLOAD: Missing or invalid audit input object",
          detail: "Audit input must be a non-null JSON object.",
          fix: "Provide input containing unauth_status, www_authenticate, prm, and as_metadata.",
        }]
      };
    }

    const findings = [];
    const ruleIds = new Set();

    const mcpUrl = typeof input.mcp_url === "string" ? input.mcp_url : "";
    const unauthStatus = input.unauth_status;
    const wwwAuth = typeof input.www_authenticate === "string" ? input.www_authenticate : "";
    const prmStatus = input.prm_status;
    const prm = input.prm && typeof input.prm === "object" ? input.prm : null;
    const asMeta = input.as_metadata && typeof input.as_metadata === "object" ? input.as_metadata : null;

    // 1. Check RFC 9728 Protected Resource Metadata (PRM)
    // WWW-Authenticate header must contain resource_metadata and PRM endpoint must return valid status/metadata
    const hasPrmInHeader = /resource_metadata\s*=\s*["']?https?:\/\/[^"'\s]+/i.test(wwwAuth);
    const prmAvailable = prmStatus === 200 && prm !== null;

    if (!hasPrmInHeader || !prmAvailable) {
      ruleIds.add("MCP_OAUTH_MISSING_PRM");
      findings.push({
        rule_id: "MCP_OAUTH_MISSING_PRM",
        severity: SEV.CRITICAL,
        title: "MCP_OAUTH_MISSING_PRM: Missing RFC 9728 Protected Resource Metadata",
        detail: `MCP endpoint '${mcpUrl}' 401 unauthenticated response omits 'WWW-Authenticate: Bearer resource_metadata=...' or /.well-known/oauth-protected-resource returned non-200 status (${prmStatus || "missing"}).`,
        fix: "Implement RFC 9728 Protected Resource Metadata header on 401 responses and serve valid JSON at /.well-known/oauth-protected-resource.",
      });
    }

    // 2. Check RFC 7636 PKCE S256-only enforcement (OAuth 2.1 forbids 'plain' and mandates 'S256')
    if (asMeta) {
      const challengeMethods = Array.isArray(asMeta.code_challenge_methods_supported)
        ? asMeta.code_challenge_methods_supported
        : [];
      
      const hasPlain = challengeMethods.some((m) => typeof m === "string" && m.toLowerCase() === "plain");
      if (hasPlain) {
        ruleIds.add("MCP_OAUTH_PKCE_PLAIN");
        findings.push({
          rule_id: "MCP_OAUTH_PKCE_PLAIN",
          severity: SEV.HIGH,
          title: "MCP_OAUTH_PKCE_PLAIN: Authorization server advertises OAuth-2.1-forbidden 'plain' PKCE",
          detail: "Authorization server advertises 'plain' in code_challenge_methods_supported. OAuth 2.1 requires S256 and strictly disallows 'plain' PKCE to prevent authorization code interception.",
          fix: "Remove 'plain' from code_challenge_methods_supported and require S256 code challenge method.",
        });
      }

      const hasS256 = challengeMethods.some((m) => typeof m === "string" && m.toUpperCase() === "S256");
      if (!hasS256) {
        ruleIds.add("MCP_OAUTH_PKCE_MISSING_S256");
        findings.push({
          rule_id: "MCP_OAUTH_PKCE_MISSING_S256",
          severity: SEV.HIGH,
          title: "MCP_OAUTH_PKCE_MISSING_S256: Authorization server omits required S256 PKCE support",
          detail: "Authorization server does not advertise 'S256' in code_challenge_methods_supported. OAuth 2.1 strictly mandates SHA-256 code challenges (S256).",
          fix: "Add 'S256' to code_challenge_methods_supported and mandate PKCE S256 for all authorization code flows.",
        });
      }

      // 3. Check RFC 8707 Resource Indicators
      // Prevents audience-less token replay across distinct MCP servers
      const resourceIndicatorsSupported = Boolean(
        asMeta.resource_indicators_supported === true ||
        (Array.isArray(asMeta.resource_indicators_supported) && asMeta.resource_indicators_supported.length > 0)
      );

      if (!resourceIndicatorsSupported) {
        ruleIds.add("MCP_OAUTH_NO_RESOURCE_INDICATOR");
        findings.push({
          rule_id: "MCP_OAUTH_NO_RESOURCE_INDICATOR",
          severity: SEV.HIGH,
          title: "MCP_OAUTH_NO_RESOURCE_INDICATOR: Missing RFC 8707 Resource Indicators support",
          detail: "Authorization server omits 'resource_indicators_supported: true'. Without RFC 8707 resource indicators, access tokens lack audience binding and can be replayed across distinct MCP servers.",
          fix: "Enable RFC 8707 resource indicators on the authorization server and advertise 'resource_indicators_supported: true'.",
        });
      }

      // 4. Check HTTPS Insecure Issuer (RFC 8414 & OAuth 2.1 require TLS except localhost)
      const issuer = typeof asMeta.issuer === "string" ? asMeta.issuer : "";
      const authEndpoint = typeof asMeta.authorization_endpoint === "string" ? asMeta.authorization_endpoint : "";
      const tokenEndpoint = typeof asMeta.token_endpoint === "string" ? asMeta.token_endpoint : "";
      
      const isInsecure = (url) => {
        if (!url) return false;
        try {
          const parsed = new URL(url);
          if (parsed.protocol === "http:") {
            const host = parsed.hostname.toLowerCase();
            return host !== "localhost" && host !== "127.0.0.1" && host !== "[::1]";
          }
          return false;
        } catch {
          return url.startsWith("http://") && !url.startsWith("http://localhost") && !url.startsWith("http://127.0.0.1");
        }
      };

      const prmServers = prm && Array.isArray(prm.authorization_servers) ? prm.authorization_servers : [];
      const hasHttpPrmServer = prmServers.some((srv) => isInsecure(srv));

      if (isInsecure(issuer) || isInsecure(authEndpoint) || isInsecure(tokenEndpoint) || hasHttpPrmServer) {
        ruleIds.add("MCP_OAUTH_INSECURE_ISSUER");
        findings.push({
          rule_id: "MCP_OAUTH_INSECURE_ISSUER",
          severity: SEV.CRITICAL,
          title: "MCP_OAUTH_INSECURE_ISSUER: Non-TLS cleartext HTTP authorization server or issuer",
          detail: `Protected resource or authorization metadata references non-TLS cleartext http:// endpoint (${issuer || prmServers[0] || authEndpoint}). OAuth 2.1 mandates TLS encryption for all endpoints outside localhost.`,
          fix: "Enforce HTTPS for all authorization server endpoints, metadata URLs, and resource identifiers.",
        });
      }
    } else {
      // Missing authorization server metadata entirely
      ruleIds.add("MCP_OAUTH_MISSING_AS_METADATA");
      findings.push({
        rule_id: "MCP_OAUTH_MISSING_AS_METADATA",
        severity: SEV.HIGH,
        title: "MCP_OAUTH_MISSING_AS_METADATA: Missing authorization server metadata",
        detail: "No authorization server metadata (RFC 8414) was provided or resolved for auditing.",
        fix: "Serve valid RFC 8414 authorization server metadata at /.well-known/oauth-authorization-server.",
      });
    }

    const compliant = findings.length === 0;
    let severity = "NONE";
    if (findings.some((f) => f.severity === SEV.CRITICAL)) {
      severity = SEV.CRITICAL;
    } else if (findings.some((f) => f.severity === SEV.HIGH)) {
      severity = SEV.HIGH;
    } else if (findings.some((f) => f.severity === SEV.MEDIUM)) {
      severity = SEV.MEDIUM;
    }

    return {
      version: VERSION,
      compliant,
      severity,
      rule_ids: Array.from(ruleIds),
      findings,
    };
  }
}
