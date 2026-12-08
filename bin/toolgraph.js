#!/usr/bin/env node
import fs from "node:fs";
import process from "node:process";
import {
  analyzeToolgraph,
  generateLockfile,
  verifyLockfile,
  toMarkdown,
  toSarif,
} from "../src/index.js";

function printHelp() {
  console.log(`toolgraph v0.1.0 — Static MCP & Agentic Toolchain Security Auditor

Usage:
  toolgraph audit <file.json | -> [options]
  toolgraph lock <file.json | ->
  toolgraph verify <file.json | -> --lockfile <toolgraph-lock.json>

Options:
  --format <text|json|sarif|markdown>  Output format for audit (default: text)
  --lockfile <path>                    Lockfile path for verify subcommand
  --fail-on <critical|high|medium|low> Exit non-zero threshold (default: high)
  --help                               Show help
`);
}

function readInput(target) {
  if (!target || target === "-") {
    return fs.readFileSync(0, "utf8");
  }
  return fs.readFileSync(target, "utf8");
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
  printHelp();
  process.exit(0);
}

let cmd = "audit";
let startIdx = 0;
if (["audit", "lock", "verify"].includes(args[0])) {
  cmd = args[0];
  startIdx = 1;
}

let target = null;
let format = "text";
let lockfilePath = null;
let failOn = "high";

for (let i = startIdx; i < args.length; i++) {
  const arg = args[i];
  if (arg === "--format" && args[i + 1]) format = args[++i];
  else if (arg === "--lockfile" && args[i + 1]) lockfilePath = args[++i];
  else if (arg === "--fail-on" && args[i + 1]) failOn = args[++i];
  else if (!arg.startsWith("-") || arg === "-") target = arg;
}

const raw = readInput(target);

if (cmd === "lock") {
  console.log(JSON.stringify(generateLockfile(raw), null, 2));
  process.exit(0);
}

if (cmd === "verify") {
  if (!lockfilePath) {
    console.error("Error: --lockfile <path> is required for verify");
    process.exit(2);
  }
  const lockRaw = fs.readFileSync(lockfilePath, "utf8");
  const ver = verifyLockfile(raw, lockRaw);
  console.log(JSON.stringify(ver, null, 2));
  process.exit(ver.verified ? 0 : 1);
}

const result = analyzeToolgraph(raw);
if (!result.valid) {
  console.error(`Error: ${result.parseError}`);
  process.exit(2);
}

if (format === "json") {
  console.log(JSON.stringify(result, null, 2));
} else if (format === "sarif") {
  console.log(JSON.stringify(toSarif(result, target || "mcp.json"), null, 2));
} else if (format === "markdown") {
  console.log(toMarkdown(result));
} else {
  const s = result.summary;
  console.log(`toolgraph · ${result.detectedFormat} · Score ${result.score}/100`);
  console.log(
    `Critical: ${s.critical} | High: ${s.high} | Medium: ${s.medium} | Low: ${s.low} | Passed: ${s.passed}\n`
  );
  for (const f of result.findings) {
    console.log(`[${f.severity.toUpperCase()}] ${f.id} (${f.resource}): ${f.title}`);
    console.log(`  Impact: ${f.exploit}`);
    console.log(`  Fix:    ${f.remediation}\n`);
  }
}

const ranks = { critical: 4, high: 3, medium: 2, low: 1, none: 99 };
const threshold = ranks[failOn] || 3;
const triggered = result.findings.some((f) => (ranks[f.severity] || 0) >= threshold);
process.exit(triggered ? 1 : 0);
