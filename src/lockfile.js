import { canonicalJson, sha256Hex } from "./sha256.js";

function extractLockTargets(doc) {
  const servers = {};
  if (doc.mcpServers && typeof doc.mcpServers === "object") {
    for (const [name, cfg] of Object.entries(doc.mcpServers)) {
      const normalized = {
        command: cfg.command || null,
        args: cfg.args || [],
        url: cfg.url || null,
        envKeys: cfg.env ? Object.keys(cfg.env).sort() : [],
        tools: Array.isArray(cfg.tools) ? cfg.tools : [],
      };
      servers[name] = {
        sha256: sha256Hex(canonicalJson(normalized)),
        toolCount: normalized.tools.length,
        tools: Object.fromEntries(
          normalized.tools.map((t) => [t.name, sha256Hex(canonicalJson(t))])
        ),
      };
    }
  } else {
    const tools = doc.result?.tools || doc.tools || [];
    servers["default"] = {
      sha256: sha256Hex(canonicalJson(tools)),
      toolCount: tools.length,
      tools: Object.fromEntries(
        tools.map((t) => [t.name, sha256Hex(canonicalJson(t))])
      ),
    };
  }
  return servers;
}

export function generateLockfile(rawInput) {
  const doc = typeof rawInput === "string" ? JSON.parse(rawInput) : rawInput;
  const servers = extractLockTargets(doc);
  return {
    lockfileVersion: 1,
    algorithm: "rfc8785-sha256",
    generatedBy: "@seruken/toolgraph@0.1.0",
    servers,
  };
}

export function verifyLockfile(rawInput, lockfileInput) {
  const doc = typeof rawInput === "string" ? JSON.parse(rawInput) : rawInput;
  const expected =
    typeof lockfileInput === "string" ? JSON.parse(lockfileInput) : lockfileInput;
  const actual = extractLockTargets(doc);

  const mismatches = [];
  for (const [srvName, expSrv] of Object.entries(expected.servers || {})) {
    const actSrv = actual[srvName];
    if (!actSrv) {
      mismatches.push({ server: srvName, kind: "missing-server", detail: "Server removed from configuration." });
      continue;
    }
    if (actSrv.sha256 !== expSrv.sha256) {
      for (const [toolName, expHash] of Object.entries(expSrv.tools || {})) {
        const actHash = actSrv.tools?.[toolName];
        if (!actHash) {
          mismatches.push({ server: srvName, tool: toolName, kind: "removed-tool", detail: `Tool "${toolName}" removed.` });
        } else if (actHash !== expHash) {
          mismatches.push({
            server: srvName,
            tool: toolName,
            kind: "schema-drift",
            detail: `Tool "${toolName}" schema or description mutated (possible rug-pull).`,
          });
        }
      }
      for (const toolName of Object.keys(actSrv.tools || {})) {
        if (!expSrv.tools?.[toolName]) {
          mismatches.push({ server: srvName, tool: toolName, kind: "added-tool", detail: `Unapproved tool "${toolName}" injected.` });
        }
      }
      if (mismatches.filter((m) => m.server === srvName).length === 0) {
        mismatches.push({
          server: srvName,
          kind: "server-config-drift",
          detail: "Server command, args, URL, or env keys modified.",
        });
      }
    }
  }
  for (const srvName of Object.keys(actual)) {
    if (!expected.servers?.[srvName]) {
      mismatches.push({ server: srvName, kind: "added-server", detail: `Unapproved server "${srvName}" added.` });
    }
  }

  return {
    verified: mismatches.length === 0,
    mismatches,
  };
}
