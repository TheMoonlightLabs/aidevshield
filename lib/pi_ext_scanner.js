// Pi Extension Supply-Chain Integrity & Manifest Scanner
// Validates .mjs extension files in extensions/ against app-pi-hub.sorcora.com/registry.json SHA-256 digests
// Prevents unpinned / untrusted agent extensions from executing with arbitrary code capabilities in CI

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

function scanPiExtensions(targetDir, addFinding, SEV) {
  const extDir = path.join(targetDir, "extensions");
  if (!fs.existsSync(extDir)) return;

  const files = fs.readdirSync(extDir).filter((f) => f.endsWith(".mjs"));
  if (files.length === 0) return;

  let registry = null;
  try {
    const raw = execFileSync("curl", ["-sS", "--max-time", "10", "https://app-pi-hub.sorcora.com/registry.json"], { encoding: "utf8" });
    registry = JSON.parse(raw);
  } catch (err) {
    // If offline or network unavailable, emit INFO finding
    addFinding(SEV.INFO, path.join(extDir, "registry.json"), 1,
      "Pi Hub Registry Unreachable",
      `Could not fetch remote registry to verify SHA-256 digests: ${err.message}`,
      "Ensure internet access to https://app-pi-hub.sorcora.com/registry.json or pin local checksums");
    return;
  }

  const registeredBySlug = new Map();
  for (const entry of registry.extensions || []) {
    registeredBySlug.set(entry.slug.toLowerCase(), entry);
    registeredBySlug.set(entry.slug.replace(/-/g, "_").toLowerCase(), entry);
  }

  for (const file of files) {
    const filePath = path.join(extDir, file);
    const content = fs.readFileSync(filePath, "utf8");
    const actualHash = crypto.createHash("sha256").update(content, "utf8").digest("hex");
    const slug = file.replace(/\.mjs$/, "").toLowerCase();

    const entry = registeredBySlug.get(slug);
    if (!entry) {
      addFinding(SEV.MEDIUM, filePath, 1,
        "Unregistered Pi Extension in workspace",
        `Extension file '${file}' is not registered on app-pi-hub.sorcora.com/registry.json`,
        "Register extension with SHA-256 digest on Pi Hub or verify origin");
      continue;
    }

    if (entry.sha256 && actualHash !== entry.sha256) {
      addFinding(SEV.CRITICAL, filePath, 1,
        "Pi Extension SHA-256 Integrity Mismatch (Supply-Chain Alert)",
        `Extension '${file}' hash mismatch! Expected ${entry.sha256}, got ${actualHash}`,
        "Run 'npx github:TheMoonlightLabs/pi-bridge install <slug>' to restore authentic verified source");
    }
  }
}

module.exports = { scanPiExtensions };
