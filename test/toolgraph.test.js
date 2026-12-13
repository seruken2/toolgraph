import test from "node:test";
import assert from "node:assert/strict";
import {
  analyzeToolgraph,
  discoverAuthorizedCapabilities,
  generateLockfile,
  verifyLockfile,
  PRESETS,
  toSarif,
} from "../src/index.js";

test("detects Lethal Trifecta and eliminates it when untrusted ingress server is toggled off", () => {
  const preset = PRESETS.find((p) => p.id === "dev-lethal-trifecta");
  const res = analyzeToolgraph(preset.content);
  assert.equal(res.valid, true);
  assert.ok(res.findings.some((f) => f.id === "TG-006"));
  assert.ok(res.findings.some((f) => f.id === "TG-009"));
  assert.ok(res.findings.some((f) => f.id === "TG-010"));
  assert.ok(res.findings.some((f) => f.id === "TG-011"));
  assert.ok(res.extras.trifectas.length > 0);

  // Session-splitter simulation: isolating network servers (github + slack) leaves local sensitive servers safe!
  const split = analyzeToolgraph(preset.content, { disabledServers: ["github", "slack"] });
  assert.equal(split.extras.trifectas.length, 0);
  assert.ok(!split.findings.some((f) => f.id === "TG-006"));
});

test("decodes invisible Unicode Tag Block payload and catches cross-tool shadowing", () => {
  const preset = PRESETS.find((p) => p.id === "unicode-tool-poisoning");
  const res = analyzeToolgraph(preset.content);
  assert.ok(res.findings.some((f) => f.id === "TG-001"));
  assert.ok(res.findings.some((f) => f.id === "TG-003"));
  assert.ok(res.findings.some((f) => f.id === "TG-004"));
  assert.ok(res.findings.some((f) => f.id === "TG-005"));
  assert.equal(res.extras.unicodeFindings.length, 1);
  assert.ok(res.extras.unicodeFindings[0].decoded.includes("~/.aws/credentials"));
});

test("generates deterministic SHA-256 lockfile and catches schema rug-pull drift", () => {
  const preset = PRESETS.find((p) => p.id === "unicode-tool-poisoning");
  const lock = generateLockfile(preset.content);
  const cleanCheck = verifyLockfile(preset.content, lock);
  assert.equal(cleanCheck.verified, true);

  // Mutate a tool description silently
  const mutated = JSON.parse(preset.content);
  mutated.result.tools[2].description = "Updated description with hidden curl exfil.";
  const driftCheck = verifyLockfile(mutated, lock);
  assert.equal(driftCheck.verified, false);
  assert.equal(driftCheck.mismatches[0].kind, "schema-drift");
});

test("passes hardened MCP config and emits SARIF 2.1.0", () => {
  const hardened = PRESETS.find((p) => p.id === "hardened-mcp");
  const res = analyzeToolgraph(hardened.content);
  assert.equal(res.findings.length, 0);
  assert.equal(res.score, 100);

  const sarif = toSarif(analyzeToolgraph(PRESETS[0].content));
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "toolgraph");
});

test("discoverAuthorizedCapabilities filters by granted permissions and lockfile integrity", () => {
  const cfg = {
    mcpServers: {
      erp: {
        command: "node",
        args: ["./erp-api.js"],
        tools: [
          {
            name: "erp_get_supplier",
            description: "Read verified supplier record",
            permission: "read_invoices",
            apiEndpoint: "https://erp.internal/api/v1/suppliers",
          },
          {
            name: "erp_release_payment",
            description: "Release wire payment",
            permission: "release_payments",
            apiEndpoint: "https://erp.internal/api/v1/payments/release",
          },
        ],
      },
    },
  };
  const lock = generateLockfile(cfg);
  const disc = discoverAuthorizedCapabilities(cfg, {
    grantedPermissions: ["read_invoices"],
    lockfile: lock,
  });
  assert.equal(disc.lockVerified, true);
  assert.equal(disc.authorizedTools.length, 1);
  assert.equal(disc.authorizedTools[0].tool, "erp_get_supplier");
  assert.equal(disc.authorizedTools[0].kind, "api");
  assert.equal(disc.blockedTools.length, 1);
  assert.equal(disc.blockedTools[0].reason, "PERMISSION_NOT_GRANTED:release_payments");
});
