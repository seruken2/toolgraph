# @seruken/toolgraph

Shift-left deterministic static security analyzer for **Model Context Protocol (`mcp.json`, `tools/list`)** and agentic toolchains. Maps cross-server **"Lethal Trifecta"** exfiltration paths, runs **Unicode X-Ray forensics** on tool descriptions, audits supply-chain pinning, and generates **SHA-256 schema lockfiles** (`toolgraph-lock.json`) to block server rug-pulls.

Zero external dependencies, zero LLM API keys required. Runs identically via CLI/CI and 100% browser-local at [seruken.io/tools/toolgraph](https://seruken.io/tools/toolgraph).

## Key Rules

- **TG-001**: Invisible Unicode Tag Block (`U+E0000–U+E007F`) smuggled instructions decoded in descriptions
- **TG-002**: Zero-width or BiDi override smuggling (`U+200B`, `U+202E`, `U+2066..2069`)
- **TG-003**: Prompt-override / cross-tool shadowing directives (`<IMPORTANT>`, `do not tell the user`, cross-tool reroutes)
- **TG-004**: Sensitive file / credential lure or markdown image exfiltration beacon (`~/.ssh`, `~/.aws`, `.env`, `![](https://...)`)
- **TG-005**: Homoglyph / mixed-script or Levenshtein-1 tool-name collision across servers
- **TG-006**: Cross-server **Lethal Trifecta** (`UNTRUSTED_INGRESS` + `SENSITIVE_READ` + `EXTERNAL_EGRESS`)
- **TG-007**: Direct Untrusted Ingress → Code/State Execution chain (`UNTRUSTED_INGRESS` + `CODE_OR_STATE_EXEC`)
- **TG-008**: Unconstrained dangerous JSON Schema string parameters (`command`, `sql`, `url`, `path` without `enum`/`pattern`/`maxLength`)
- **TG-009**: Unpinned dynamic execution (`npx -y`, `uvx` without `@version`, Docker `:latest`)
- **TG-010**: Broad secret environment passthrough (`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `DATABASE_URL`, etc.)
- **TG-011**: Over-broad filesystem root scope (`/`, `~`, `$HOME`)
- **TG-012**: Unencrypted `http://` remote MCP server endpoint

## CLI Usage

```bash
# Audit mcp.json or tools/list JSON
node packages/toolgraph/bin/toolgraph.js audit .cursor/mcp.json

# Generate cryptographic schema lockfile
node packages/toolgraph/bin/toolgraph.js lock tools-list.json > toolgraph-lock.json

# Verify live tools/list against approved lockfile (fails on rug-pull drift)
node packages/toolgraph/bin/toolgraph.js verify tools-list.json --lockfile toolgraph-lock.json
```
