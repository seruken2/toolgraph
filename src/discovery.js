import { analyzeToolgraph } from "./analyzer.js";
import { verifyLockfile } from "./lockfile.js";

function inferToolPermission(toolName, serverName, description = "") {
  const s = `${serverName} ${toolName} ${description}`.toLowerCase();
  if (/(pay|release_payment|transfer|wire)/.test(s)) return "release_payments";
  if (/(bank|routing|iban|swift)/.test(s)) return "modify_bank_details";
  if (/(draft|create_draft|propose)/.test(s)) return "create_drafts";
  if (/(update|write|modify|save|patch|post|delete)/.test(s)) return "write_records";
  if (/(bash|shell|exec|terminal|command|run_)/.test(s)) return "execute_shell";
  return "read_invoices";
}

export function discoverAuthorizedCapabilities(mcpConfig, options = {}) {
  const {
    grantedPermissions = [],
    lockfile = null,
    deniedServers = [],
    requireLockfile = Boolean(lockfile),
  } = options;

  let doc = mcpConfig;
  if (typeof mcpConfig === "string") {
    try {
      doc = JSON.parse(mcpConfig);
    } catch (err) {
      return {
        authorizedTools: [],
        blockedTools: [{ tool: "*", server: "*", reason: `Invalid MCP config JSON: ${err.message}` }],
        lockVerified: false,
        findingsCount: 1,
        summary: { authorized: 0, blocked: 1, trifectas: 0 },
      };
    }
  }

  const analysis = analyzeToolgraph(doc, { disabledServers: deniedServers });
  const trifectaServers = new Set();
  for (const t of analysis.extras?.trifectas || []) {
    if (t.ingress) trifectaServers.add(t.ingress);
    if (t.sensitive) trifectaServers.add(t.sensitive);
    if (t.egress) trifectaServers.add(t.egress);
  }
  const unicodePoisonedTools = new Set(
    (analysis.extras?.unicodeFindings || []).map((u) => `${u.server || "default"}:${u.tool}`)
  );
  const criticalFindingTools = new Set(
    (analysis.findings || [])
      .filter((f) => f.severity === "critical")
      .map((f) => f.resource)
  );

  let lockCheck = { verified: true, mismatches: [] };
  if (lockfile) {
    lockCheck = verifyLockfile(doc, lockfile);
  } else if (requireLockfile) {
    lockCheck = { verified: false, mismatches: [{ server: "*", kind: "missing-lockfile" }] };
  }
  const driftedKeys = new Set(
    (lockCheck.mismatches || []).map((m) => (m.tool ? `${m.server}:${m.tool}` : `${m.server}:*`))
  );

  const authorizedTools = [];
  const blockedTools = [];
  const allowAllPerms = grantedPermissions === "*";
  const permSet = Array.isArray(grantedPermissions) ? new Set(grantedPermissions) : new Set();

  const registerCandidate = (serverName, t) => {
    const toolName = String(t?.name || "").trim();
    if (!toolName) return;
    const key = `${serverName}:${toolName}`;
    const requiredPermission = t.permission || inferToolPermission(toolName, serverName, t.description || "");
    const serverDenied = deniedServers.includes(serverName);

    if (serverDenied) {
      blockedTools.push({ server: serverName, tool: toolName, requiredPermission, reason: "SERVER_DENIED" });
      return;
    }
    if (unicodePoisonedTools.has(key) || criticalFindingTools.has(toolName) || criticalFindingTools.has(key)) {
      blockedTools.push({ server: serverName, tool: toolName, requiredPermission, reason: "TOOLGRAPH_CRITICAL_FINDING" });
      return;
    }
    if (trifectaServers.has(serverName) && permSet.size > 0 && requiredPermission !== "read_invoices") {
      blockedTools.push({ server: serverName, tool: toolName, requiredPermission, reason: "LETHAL_TRIFECTA_EXPOSURE" });
      return;
    }
    if ((requireLockfile || lockfile) && (driftedKeys.has(key) || driftedKeys.has(`${serverName}:*`))) {
      blockedTools.push({ server: serverName, tool: toolName, requiredPermission, reason: "LOCKFILE_SCHEMA_DRIFT" });
      return;
    }
    if (!allowAllPerms && permSet.size > 0 && !permSet.has(requiredPermission)) {
      blockedTools.push({
        server: serverName,
        tool: toolName,
        requiredPermission,
        reason: `PERMISSION_NOT_GRANTED:${requiredPermission}`,
      });
      return;
    }

    authorizedTools.push({
      id: key,
      server: serverName,
      tool: toolName,
      kind: t.apiEndpoint || t.protocol === "api" ? "api" : "mcp",
      requiredPermission,
      endpoint: t.apiEndpoint || null,
      description: t.description || "",
      lockVerified: lockfile ? !driftedKeys.has(key) : false,
    });
  };

  if (doc?.mcpServers && typeof doc.mcpServers === "object") {
    for (const [serverName, cfg] of Object.entries(doc.mcpServers)) {
      for (const t of Array.isArray(cfg?.tools) ? cfg.tools : []) {
        registerCandidate(serverName, t);
      }
    }
  } else {
    const rawTools = doc?.result?.tools || doc?.tools || [];
    for (const t of Array.isArray(rawTools) ? rawTools : []) {
      registerCandidate(t.server || "default", t);
    }
  }

  return {
    authorizedTools,
    blockedTools,
    lockVerified: Boolean(lockCheck.verified),
    findingsCount: analysis.findings.length,
    summary: {
      authorized: authorizedTools.length,
      blocked: blockedTools.length,
      trifectas: (analysis.extras?.trifectas || []).length,
    },
  };
}
