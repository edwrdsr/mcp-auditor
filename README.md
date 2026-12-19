\# mcp-auditor



A deterministic, zero-dependency Python CLI that audits Model Context Protocol (MCP) server configurations (`claude\_desktop\_config.json`, `mcp.json`) for security and permission risks before deployment.



\## Security Checks



| Rule ID | Severity | Check |

| :--- | :--- | :--- |

| `MCP-001` | CRITICAL | Hardcoded secrets or API keys in `env` or `args` |

| `MCP-002` | HIGH | Direct shell/privileged binaries (`bash`, `powershell`, `sudo`) or permission-bypass flags |

| `MCP-003` | HIGH | Overly broad filesystem mounts (`/`, `\~`, `C:\\`, `/etc`, `/root`) |

| `MCP-004` | MEDIUM | Unpinned package execution (`npx` / `uvx` without explicit versions) |

| `MCP-005` | MEDIUM | Unencrypted remote `http://` MCP endpoints |



\## Usage



```bash

\# Terminal report (exits 1 if HIGH or CRITICAL findings exist)

python -m mcp\_auditor.cli tests/sample\_bad.json



\# JSON output for CI/CD pipelines

python -m mcp\_auditor.cli tests/sample\_bad.json --json



\# Customize failure threshold (CRITICAL, HIGH, MEDIUM, NONE)

python -m mcp\_auditor.cli path/to/mcp.json --fail-on MEDIUM

