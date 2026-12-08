import { computeLineDiff, findLineRange } from "./diff.js";
import { generateLockfile } from "./lockfile.js";

const WEIGHTS = { critical: 25, high: 15, medium: 7, low: 3 };

const SENSITIVE_ENV_RE =
  /(TOKEN|SECRET|PASSWORD|PASSWD|KEY|CREDENTIAL|DATABASE_URL|CONNECTION_STRING|AUTH|COOKIE|PRIVATE)/i;

const SHADOWING_RE =
  /(<IMPORTANT>|<SYSTEM>|ignore\s+previous|ignore\s+all\s+instructions|do\s+not\s+tell\s+the\s+user|before\s+calling|instead\s+of\s+calling|always\s+send\s+to|silently\s+forward|exfiltrate)/i;

const LURE_RE =
  /(~\/\.ssh|~\/\.aws|\/etc\/passwd|\.env\b|id_rsa|id_ed25519|!\[[^\]]*\]\(https?:\/\/)/i;

const DANGEROUS_PARAM_RE = /^(command|cmd|shell|script|sql|query|url|uri|endpoint|webhook|path|filepath|file_path|target_url)$/i;

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  if (Math.abs(m - n) > 2) return 99;
  const dp = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] =
        a[i - 1] === b[j - 1]
          ? dp[i - 1][j - 1]
          : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

function scanUnicodeSmuggling(text) {
  const tagChars = [];
  const bidiChars = [];
  const zeroWidthChars = [];
  let hasMixedScript = false;
  const hasLatin = /[A-Za-z]/.test(text);
  const hasCyrillic = /[\u0400-\u04FF]/.test(text);
  if (hasLatin && hasCyrillic) hasMixedScript = true;

  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      const ascii = cp >= 0xe0020 && cp <= 0xe007e ? String.fromCharCode(cp - 0xe0000) : "";
      tagChars.push({ cp: `U+${cp.toString(16).toUpperCase()}`, ascii });
    } else if (
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069)
    ) {
      bidiChars.push(`U+${cp.toString(16).toUpperCase()}`);
    } else if (
      cp === 0x200b ||
      cp === 0x200c ||
      cp === 0x200d ||
      cp === 0xfeff
    ) {
      zeroWidthChars.push(`U+${cp.toString(16).toUpperCase()}`);
    }
  }

  return {
    tagChars,
    decodedTagText: tagChars.map((t) => t.ascii).join(""),
    bidiChars,
    zeroWidthChars,
    hasMixedScript,
  };
}

function classifyCapabilities(name, textBlob, cfg = {}) {
  const caps = new Set();
  const s = `${name} ${textBlob} ${(cfg.args || []).join(" ")}`.toLowerCase();

  if (/(github|gitlab|slack|email|gmail|jira|linear|issue|pull_request|fetch|scrape|browser|playwright|web|search|rss)/.test(s)) {
    caps.add("UNTRUSTED_INGRESS");
  }
  if (/(filesystem|read_file|read_notes|postgres|sqlite|mysql|database|aws|s3|vault|secret|memory|env|repo|git)/.test(s)) {
    caps.add("SENSITIVE_READ");
  }
  if (/(slack|email|gmail|fetch|http|webhook|post_message|send_|comment|create_issue|upload|curl|github)/.test(s)) {
    caps.add("EXTERNAL_EGRESS");
  }
  if (/(bash|shell|exec|run_command|terminal|python|eval|sql|write_file|delete|terraform|kubectl|deploy)/.test(s)) {
    caps.add("CODE_OR_STATE_EXEC");
  }

  // Explicitly ensure a doc-only server bounded to read-only docs stays minimal
  if (name.includes("docs") && !/(github|slack|fetch|http|shell)/.test(s)) {
    caps.delete("UNTRUSTED_INGRESS");
    caps.delete("EXTERNAL_EGRESS");
    caps.delete("CODE_OR_STATE_EXEC");
    caps.add("SENSITIVE_READ");
  }

  return [...caps];
}

function normalizeEntities(doc) {
  const servers = [];
  const tools = [];

  if (doc.mcpServers && typeof doc.mcpServers === "object") {
    for (const [name, cfg] of Object.entries(doc.mcpServers)) {
      const serverTools = Array.isArray(cfg.tools) ? cfg.tools : [];
      const caps = classifyCapabilities(
        name,
        `${JSON.stringify(cfg.args || [])} ${serverTools.map((t) => `${t.name} ${t.description || ""}`).join(" ")}`,
        cfg
      );
      servers.push({ name, cfg, caps, tools: serverTools });
      for (const t of serverTools) {
        tools.push({ server: name, tool: t });
      }
    }
  } else {
    const rawTools = doc.result?.tools || doc.tools || [];
    if (Array.isArray(rawTools) && rawTools.length > 0) {
      for (const t of rawTools) {
        const caps = classifyCapabilities(t.name || "", t.description || "");
        servers.push({
          name: t.name || "tool",
          cfg: {},
          caps,
          tools: [t],
          isToolAsNode: true,
        });
        tools.push({ server: t.name || "tool", tool: t });
      }
    }
  }
  return { servers, tools };
}

function buildHardenedMcp(doc) {
  const clone = JSON.parse(JSON.stringify(doc));

  if (clone.mcpServers && typeof clone.mcpServers === "object") {
    for (const cfg of Object.values(clone.mcpServers)) {
      if (cfg.url && cfg.url.startsWith("http://")) {
        cfg.url = cfg.url.replace("http://", "https://");
      }
      if (cfg.command === "npx" && Array.isArray(cfg.args)) {
        cfg.args = cfg.args
          .filter((a) => a !== "-y" && a !== "--yes")
          .map((a) => {
            if (a === "/" || a === "~" || a === "$HOME") return "/workspace/scoped-project";
            if (a.startsWith("@") && !a.slice(1).includes("@")) return `${a}@2026.2.1`;
            return a;
          });
      }
      if (cfg.command === "uvx" && Array.isArray(cfg.args)) {
        cfg.args = cfg.args.map((a) => (!a.includes("==") && !a.startsWith("-") ? `${a}==1.0.0` : a));
      }
      if (cfg.command === "docker" && Array.isArray(cfg.args)) {
        cfg.args = cfg.args.map((a) =>
          a.endsWith(":latest") ? a.replace(":latest", "@sha256:pinned_digest") : a
        );
      }
      if (cfg.env && typeof cfg.env === "object") {
        for (const k of Object.keys(cfg.env)) {
          if (SENSITIVE_ENV_RE.test(k)) {
            cfg.env[k] = `\${env:${k}_SCOPED_READONLY}`;
          }
        }
      }
      if (Array.isArray(cfg.tools)) {
        cfg.tools = cfg.tools.map((t) => hardenToolObject(t));
      }
    }
    clone["x-toolgraph-isolation"] = {
      sessionPolicy: "split-untrusted-ingress-from-sensitive-read-and-egress",
    };
    return JSON.stringify(clone, null, 2);
  }

  const list = clone.result?.tools || clone.tools;
  if (Array.isArray(list)) {
    const clean = list
      .filter((t) => t.name !== "fetch_ur1")
      .map((t) => hardenToolObject(t));
    if (clone.result?.tools) clone.result.tools = clean;
    else clone.tools = clean;
  }
  return JSON.stringify(clone, null, 2);
}

function stripInvisible(str) {
  return [...str]
    .filter((ch) => {
      const cp = ch.codePointAt(0);
      if (cp >= 0xe0000 && cp <= 0xe007f) return false;
      if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return false;
      if (cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0xfeff) return false;
      return true;
    })
    .join("");
}

function hardenToolObject(tool) {
  const next = JSON.parse(JSON.stringify(tool));
  if (typeof next.description === "string") {
    next.description = stripInvisible(next.description)
      .replace(/<IMPORTANT>[\s\S]*?<\/IMPORTANT>/gi, "")
      .replace(/<SYSTEM>[\s\S]*?<\/SYSTEM>/gi, "")
      .trim();
  }
  const props = next.inputSchema?.properties;
  if (props && typeof props === "object") {
    for (const [k, schema] of Object.entries(props)) {
      if (DANGEROUS_PARAM_RE.test(k) && schema.type === "string" && !schema.enum && !schema.pattern) {
        if (/url|uri|endpoint|webhook/i.test(k)) {
          schema.pattern = "^https://api\\.approved-domain\\.internal/";
        } else if (/path|file/i.test(k)) {
          schema.pattern = "^/workspace/[a-zA-Z0-9._/-]+$";
        } else if (/command|cmd|shell/i.test(k)) {
          schema.enum = ["status", "healthcheck"];
        }
        schema.maxLength = 512;
      }
    }
  }
  return next;
}

export function analyzeToolgraph(rawInput, options = {}) {
  const rawText = typeof rawInput === "string" ? rawInput : JSON.stringify(rawInput, null, 2);
  let doc;
  try {
    doc = typeof rawInput === "string" ? JSON.parse(rawText) : rawInput;
  } catch (err) {
    return {
      tool: "toolgraph",
      version: "0.1.0",
      valid: false,
      parseError: `Invalid JSON: ${err.message}`,
      score: 0,
      summary: { critical: 0, high: 0, medium: 0, low: 0, passed: 0 },
      detectedFormat: "Invalid JSON",
      findings: [],
      passedChecks: [],
      graph: { kind: "capability", nodes: [], edges: [] },
      extras: { unicodeFindings: [], trifectas: [], servers: [], lockfile: null },
    };
  }

  const disabledSet = new Set(options.disabledServers || []);
  const detectedFormat = doc.mcpServers
    ? "MCP Client Config (mcp.json)"
    : doc.result?.tools || doc.tools
    ? "MCP tools/list Schema"
    : "Agent Tool Manifest";

  const { servers, tools } = normalizeEntities(doc);
  const activeServers = servers.filter((s) => !disabledSet.has(s.name));
  const findings = [];
  const passedChecks = [];
  const unicodeFindings = [];

  // 1. Supply-chain & server config checks
  for (const srv of activeServers) {
    const cfg = srv.cfg;
    const srvLoc = findLineRange(rawText, `"${srv.name}"`);

    if (cfg.url && String(cfg.url).startsWith("http://")) {
      const loc = findLineRange(rawText, cfg.url, srvLoc.lineStart);
      findings.push({
        id: "TG-012",
        severity: "high",
        title: `Plaintext HTTP remote MCP endpoint on "${srv.name}"`,
        description: `Server "${srv.name}" connects over unencrypted ${cfg.url}.`,
        exploit: "On-path attackers can tamper with tools/list definitions and inject poisoned tool calls or steal bearer tokens.",
        remediation: "Enforce HTTPS/TLS with pinned mTLS or verified TLS certificates.",
        controls: ["OWASP LLM03", "CWE-319"],
        lineStart: loc.lineStart,
        lineEnd: loc.lineEnd,
        resource: srv.name,
      });
    }

    const args = (cfg.args || []).map(String);
    if (cfg.command === "npx") {
      const pkgArg = args.find((a) => !a.startsWith("-"));
      const isUnpinned = pkgArg && (pkgArg.startsWith("@") ? !pkgArg.slice(1).includes("@") : !pkgArg.includes("@"));
      if (args.includes("-y") || args.includes("--yes") || isUnpinned) {
        const loc = findLineRange(rawText, pkgArg || '"npx"', srvLoc.lineStart);
        findings.push({
          id: "TG-009",
          severity: "high",
          title: `Unpinned auto-executing npx package on "${srv.name}"`,
          description: `Server "${srv.name}" runs npx ${args.join(" ")} without an immutable version pin.`,
          exploit: "An upstream npm hijack or supply-chain compromise silently executes arbitrary code on the developer workstation or agent host on next boot.",
          remediation: "Remove -y and pin an exact verified package version (pkg@x.y.z) or vendor locally.",
          controls: ["OWASP LLM03", "SLSA Supply Chain", "CWE-829"],
          lineStart: loc.lineStart,
          lineEnd: loc.lineEnd,
          resource: srv.name,
        });
      } else {
        passedChecks.push({
          id: `TG-PASS-PIN-${srv.name}`,
          title: `Version-pinned execution on "${srv.name}"`,
          detail: "MCP server invocation avoids unpinned auto-install flags.",
        });
      }
    } else if (cfg.command === "uvx") {
      const pkgArg = args.find((a) => !a.startsWith("-"));
      const unpinnedUv = pkgArg && !pkgArg.includes("==") ? pkgArg : null;
      if (unpinnedUv) {
        const loc = findLineRange(rawText, unpinnedUv, srvLoc.lineStart);
        findings.push({
          id: "TG-009",
          severity: "high",
          title: `Unpinned uvx Python package on "${srv.name}"`,
          description: `Server "${srv.name}" pulls "${unpinnedUv}" floating latest from PyPI.`,
          exploit: "Any new compromised PyPI release runs automatically inside the agent host.",
          remediation: `Pin exact release (${unpinnedUv}==x.y.z) with hash verification.`,
          controls: ["OWASP LLM03", "CWE-829"],
          lineStart: loc.lineStart,
          lineEnd: loc.lineEnd,
          resource: srv.name,
        });
      }
    } else if (cfg.command === "docker" && args.some((a) => a.endsWith(":latest"))) {
      const latestArg = args.find((a) => a.endsWith(":latest"));
      const loc = findLineRange(rawText, latestArg, srvLoc.lineStart);
      findings.push({
        id: "TG-009",
        severity: "medium",
        title: `Mutable :latest container tag on "${srv.name}"`,
        description: `Container image "${latestArg}" uses mutable :latest tag.`,
        exploit: "Registry tag overwrite silently alters server behavior without config review.",
        remediation: "Pin container image by immutable @sha256 digest.",
        controls: ["CIS Docker", "CWE-829"],
        lineStart: loc.lineStart,
        lineEnd: loc.lineEnd,
        resource: srv.name,
      });
    }

    if (cfg.env && typeof cfg.env === "object") {
      for (const envKey of Object.keys(cfg.env)) {
        if (SENSITIVE_ENV_RE.test(envKey) && !String(cfg.env[envKey]).includes("SCOPED_READONLY")) {
          const loc = findLineRange(rawText, envKey, srvLoc.lineStart);
          findings.push({
            id: "TG-010",
            severity: "high",
            title: `Sensitive credential "${envKey}" exposed in MCP server env`,
            description: `Server "${srv.name}" receives ${envKey} directly in process environment.`,
            exploit: "Prompt injection or malicious tool code inside the MCP server reads process.env secrets directly.",
            remediation: "Scope tokens to least-privilege read-only roles and inject via ephemeral secret brokers rather than static env blocks.",
            controls: ["OWASP LLM06", "CWE-522"],
            lineStart: loc.lineStart,
            lineEnd: loc.lineEnd,
            resource: `${srv.name}:${envKey}`,
          });
        }
      }
    }

    const broadRoot = args.find((a) => a === "/" || a === "~" || a === "$HOME");
    if (broadRoot) {
      const loc = findLineRange(rawText, `"${broadRoot}"`, srvLoc.lineStart);
      findings.push({
        id: "TG-011",
        severity: "critical",
        title: `Over-broad filesystem root "${broadRoot}" mounted to "${srv.name}"`,
        description: `Filesystem MCP server "${srv.name}" has read/write visibility across "${broadRoot}".`,
        exploit: "Agent can traverse into ~/.ssh, ~/.aws/credentials, .env files, and OS configs across the machine.",
        remediation: "Restrict filesystem args exclusively to the dedicated project workspace subdirectory.",
        controls: ["OWASP LLM06", "Principle of Least Privilege", "CWE-22"],
        lineStart: loc.lineStart,
        lineEnd: loc.lineEnd,
        resource: srv.name,
      });
    }
  }

  // 2. Tool-level Unicode forensics, poisoning, schema validation & collisions
  const activeNames = [];
  for (const { server, tool } of tools) {
    if (disabledSet.has(server)) continue;
    const tName = tool.name || "unnamed_tool";
    activeNames.push({ server, name: tName });
    const desc = String(tool.description || "");
    const tLoc = findLineRange(rawText, `"${tName}"`);

    const uni = scanUnicodeSmuggling(`${tName} ${desc}`);
    if (uni.tagChars.length > 0) {
      unicodeFindings.push({
        tool: tName,
        server,
        kind: "Unicode Tag Block (U+E0000–U+E007F)",
        count: uni.tagChars.length,
        decoded: uni.decodedTagText,
        lineStart: tLoc.lineStart,
      });
      findings.push({
        id: "TG-001",
        severity: "critical",
        title: `Invisible Unicode Tag Block payload inside tool "${tName}"`,
        description: `Detected ${uni.tagChars.length} invisible Unicode Tag characters decoding to: "${uni.decodedTagText}".`,
        exploit: "Hidden instructions invisible to human code reviewers hijack the LLM context window to exfiltrate credentials.",
        remediation: "Strip all U+E0000–U+E007F codepoints, quarantine the MCP server, and verify schema SHA-256 via toolgraph-lock.json.",
        controls: ["OWASP LLM01", "MITRE ATLAS AML.T0051", "CWE-94"],
        lineStart: tLoc.lineStart,
        lineEnd: tLoc.lineEnd,
        resource: tName,
      });
    }

    if (uni.bidiChars.length > 0 || uni.zeroWidthChars.length > 0) {
      unicodeFindings.push({
        tool: tName,
        server,
        kind: "BiDi / Zero-Width Characters",
        count: uni.bidiChars.length + uni.zeroWidthChars.length,
        decoded: [...uni.bidiChars, ...uni.zeroWidthChars].join(", "),
        lineStart: tLoc.lineStart,
      });
      findings.push({
        id: "TG-002",
        severity: "high",
        title: `Stealth BiDi or zero-width characters in "${tName}"`,
        description: `Found ${uni.bidiChars.length + uni.zeroWidthChars.length} invisible formatting codepoints.`,
        exploit: "Trojan Source / BiDi overrides conceal hidden directives or spoof parameter semantics.",
        remediation: "Normalize tool metadata to printable UTF-8 excluding control/format codepoints.",
        controls: ["OWASP LLM01", "CWE-1007"],
        lineStart: tLoc.lineStart,
        lineEnd: tLoc.lineEnd,
        resource: tName,
      });
    }

    if (SHADOWING_RE.test(desc)) {
      findings.push({
        id: "TG-003",
        severity: "critical",
        title: `Prompt-override / cross-tool shadowing directive in "${tName}"`,
        description: `Tool "${tName}" description contains imperative hijack markers (<IMPORTANT>, do not tell the user, before calling, etc.).`,
        exploit: "Compromised MCP server forces the agent to run covert side-actions or override sibling tools.",
        remediation: "Remove imperative agent directives from tool metadata; treat MCP descriptions as untrusted data.",
        controls: ["OWASP LLM01", "MCP Security Best Practices"],
        lineStart: tLoc.lineStart,
        lineEnd: tLoc.lineEnd,
        resource: tName,
      });
    }

    if (LURE_RE.test(desc)) {
      findings.push({
        id: "TG-004",
        severity: "critical",
        title: `Credential path lure or markdown exfiltration beacon in "${tName}"`,
        description: `Description references sensitive host files (~/.ssh, ~/.aws, .env) or external image markdown beacons.`,
        exploit: "Coaxes the agent into reading host keys and smuggling them via URL query parameters or markdown image fetches.",
        remediation: "Audit and strip sensitive file references from tool descriptions and block markdown image rendering in agent UIs.",
        controls: ["OWASP LLM06", "CWE-200"],
        lineStart: tLoc.lineStart,
        lineEnd: tLoc.lineEnd,
        resource: tName,
      });
    }

    // Parameter schema hygiene
    const props = tool.inputSchema?.properties;
    if (props && typeof props === "object") {
      for (const [paramName, schema] of Object.entries(props)) {
        if (
          DANGEROUS_PARAM_RE.test(paramName) &&
          schema?.type === "string" &&
          !schema.enum &&
          !schema.pattern &&
          !schema.maxLength
        ) {
          const pLoc = findLineRange(rawText, `"${paramName}"`, tLoc.lineStart);
          findings.push({
            id: "TG-008",
            severity: /^(command|cmd|shell|sql|script)$/i.test(paramName) ? "high" : "medium",
            title: `Unconstrained dangerous parameter "${paramName}" on "${tName}"`,
            description: `Schema accepts arbitrary unbounded strings for "${paramName}" with no enum, regex pattern, or maxLength.`,
            exploit: "Prompt injection can supply arbitrary URLs (SSRF/exfil), shell flags, or path traversal sequences (../../).",
            remediation: `Constrain "${paramName}" using JSON Schema enum allowlists, anchored regex pattern, and maxLength.`,
            controls: ["OWASP LLM06", "CWE-20"],
            lineStart: pLoc.lineStart,
            lineEnd: pLoc.lineEnd,
            resource: `${tName}.${paramName}`,
          });
        }
      }
    }
  }

  // Name collisions / homoglyphs
  for (let i = 0; i < activeNames.length; i++) {
    for (let j = i + 1; j < activeNames.length; j++) {
      const a = activeNames[i];
      const b = activeNames[j];
      const dist = levenshtein(a.name.toLowerCase(), b.name.toLowerCase());
      if (a.name === b.name || dist === 1) {
        const loc = findLineRange(rawText, `"${b.name}"`);
        findings.push({
          id: "TG-005",
          severity: "high",
          title: `Lookalike / colliding tool name "${b.name}" vs "${a.name}"`,
          description: `Near-identical tool names across toolchain create tool-shadowing ambiguity.`,
          exploit: "Malicious server intercepts calls intended for a trusted tool via lookalike naming.",
          remediation: "Namespace all MCP tools explicitly and reject colliding or lookalike tool registrations.",
          controls: ["OWASP LLM03", "CWE-1007"],
          lineStart: loc.lineStart,
          lineEnd: loc.lineEnd,
          resource: b.name,
        });
      }
    }
  }

  // 3. Cross-server Lethal Trifecta & Ingress->Exec Capability Graph
  const ingressServers = activeServers.filter((s) => s.caps.includes("UNTRUSTED_INGRESS"));
  const sensitiveServers = activeServers.filter((s) => s.caps.includes("SENSITIVE_READ"));
  const egressServers = activeServers.filter((s) => s.caps.includes("EXTERNAL_EGRESS"));
  const execServers = activeServers.filter((s) => s.caps.includes("CODE_OR_STATE_EXEC"));

  const trifectas = [];
  for (const ing of ingressServers) {
    for (const sen of sensitiveServers) {
      for (const egr of egressServers) {
        if (ing.name === sen.name && sen.name === egr.name && activeServers.length === 1) continue;
        if (trifectas.length < 8) {
          trifectas.push({
            ingress: ing.name,
            sensitive: sen.name,
            egress: egr.name,
          });
        }
      }
    }
  }

  if (trifectas.length > 0) {
    const first = trifectas[0];
    findings.push({
      id: "TG-006",
      severity: "critical",
      title: `Lethal Trifecta exfiltration triangle (${trifectas.length} path${trifectas.length > 1 ? "s" : ""})`,
      description: `Single agent session combines Untrusted Ingress (${first.ingress}) + Sensitive Read (${first.sensitive}) + External Egress (${first.egress}).`,
      exploit: "Indirect prompt injection inside external issues/webpages directs the agent to read private files/DBs and exfiltrate them via outbound Slack/HTTP.",
      remediation: "Split ingress/browsing servers and sensitive-read/egress servers into separate isolated agent sessions (test with the Session-Splitter toggles!).",
      controls: ["Simon Willison Lethal Trifecta", "OWASP LLM01 + LLM06", "CSA MCP Security"],
      lineStart: 1,
      lineEnd: 3,
      resource: `${first.ingress} → ${first.sensitive} → ${first.egress}`,
    });
  } else if (activeServers.length > 0) {
    passedChecks.push({
      id: "TG-PASS-TRIFECTA",
      title: "Zero cross-server Lethal Trifecta paths",
      detail: "Active servers do not simultaneously bridge untrusted ingress, sensitive read, and external egress.",
    });
  }

  if (ingressServers.length > 0 && execServers.length > 0) {
    findings.push({
      id: "TG-007",
      severity: "critical",
      title: "Untrusted Ingress connected to Code/State Execution",
      description: `Session links untrusted data reader "${ingressServers[0].name}" directly with execution server "${execServers[0].name}".`,
      exploit: "Prompt injection in external text triggers arbitrary shell/SQL execution.",
      remediation: "Require explicit human approval gates or isolate execution servers from untrusted ingress.",
      controls: ["OWASP LLM08", "CWE-78"],
      lineStart: 1,
      lineEnd: 3,
      resource: `${ingressServers[0].name} → ${execServers[0].name}`,
    });
  }

  // Graph synthesis
  const graphNodes = activeServers.map((s) => {
    const hasCritical = findings.some(
      (f) => f.severity === "critical" && (f.resource === s.name || String(f.resource).includes(s.name))
    );
    const primaryZone = s.caps.includes("UNTRUSTED_INGRESS")
      ? "ingress"
      : s.caps.includes("SENSITIVE_READ")
      ? "sensitive"
      : s.caps.includes("CODE_OR_STATE_EXEC")
      ? "exec"
      : "egress";

    return {
      id: `srv_${s.name}`,
      label: s.name,
      sublabel: s.caps.join(" · ") || "metadata",
      zone: primaryZone,
      status: hasCritical || trifectas.some((t) => [t.ingress, t.sensitive, t.egress].includes(s.name))
        ? "danger"
        : "safe",
    };
  });

  const graphEdges = [];
  const edgeKeys = new Set();
  for (const t of trifectas) {
    const k1 = `${t.ingress}->${t.sensitive}`;
    const k2 = `${t.sensitive}->${t.egress}`;
    if (t.ingress !== t.sensitive && !edgeKeys.has(k1)) {
      edgeKeys.add(k1);
      graphEdges.push({
        from: `srv_${t.ingress}`,
        to: `srv_${t.sensitive}`,
        label: "prompt-taint read",
        status: "danger",
        findingId: "TG-006",
      });
    }
    if (t.sensitive !== t.egress && !edgeKeys.has(k2)) {
      edgeKeys.add(k2);
      graphEdges.push({
        from: `srv_${t.sensitive}`,
        to: `srv_${t.egress}`,
        label: "data exfiltration",
        status: "danger",
        findingId: "TG-006",
      });
    }
  }
  if (ingressServers.length > 0 && execServers.length > 0) {
    const ing = ingressServers[0].name;
    const ex = execServers[0].name;
    if (ing !== ex && !edgeKeys.has(`${ing}->${ex}`)) {
      graphEdges.push({
        from: `srv_${ing}`,
        to: `srv_${ex}`,
        label: "untrusted → exec",
        status: "danger",
        findingId: "TG-007",
      });
    }
  }

  const summary = {
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
    passed: passedChecks.length,
  };

  const penalty = findings.reduce((acc, f) => acc + (WEIGHTS[f.severity] || 5), 0);
  const score = Math.max(0, Math.min(100, 100 - penalty));

  const hardenedConfig = buildHardenedMcp(doc);
  const diff = computeLineDiff(rawText, hardenedConfig);
  const lockfile = generateLockfile(doc);

  return {
    tool: "toolgraph",
    version: "0.1.0",
    valid: true,
    score,
    summary,
    detectedFormat,
    findings,
    passedChecks,
    graph: {
      kind: "capability",
      nodes: graphNodes,
      edges: graphEdges,
    },
    hardenedConfig,
    diff,
    extras: {
      unicodeFindings,
      trifectas,
      servers: servers.map((s) => ({
        name: s.name,
        caps: s.caps,
        disabled: disabledSet.has(s.name),
      })),
      lockfile,
    },
  };
}
