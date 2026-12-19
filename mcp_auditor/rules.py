from dataclasses import dataclass, asdict
import re
from typing import Any

SEVERITY_ORDER = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}

SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9\-\._~\+\/]+=*", re.IGNORECASE),
]

SENSITIVE_KEY_WORDS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "AUTH")
DANGEROUS_COMMANDS = {"bash", "sh", "cmd", "cmd.exe", "powershell", "pwsh", "sudo"}
DANGEROUS_FLAGS = {"--allow-all", "--yolo", "--dangerously-skip-permissions"}
BROAD_PATHS = {"/", "~", "C:\\", "C:/", "/etc", "/root"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    server: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _is_env_reference(value: str) -> bool:
    v = value.strip()
    return (v.startswith("${") and v.endswith("}")) or v.startswith("$")


def _looks_like_secret(value: str) -> bool:
    return any(pattern.search(value) for pattern in SECRET_PATTERNS)


def _is_unpinned_npm_pkg(arg: str) -> bool:
    if arg.startswith("-") or arg.startswith("/") or arg.startswith("."):
        return False
    # Scoped package like @org/pkg@1.2.3 has two '@' symbols when pinned
    if arg.startswith("@"):
        return arg.count("@") < 2
    return "@" not in arg


def audit_config(config: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    servers = config.get("mcpServers", {})

    if not isinstance(servers, dict):
        return findings

    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue

        command = str(cfg.get("command", "")).strip()
        args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
        env = cfg.get("env", {}) if isinstance(cfg.get("env"), dict) else {}
        url = str(cfg.get("url", "")).strip()

        # MCP-001: Hardcoded secrets in env or args
        for k, v in env.items():
            val = str(v)
            key_upper = str(k).upper()
            if _looks_like_secret(val) or (
                any(word in key_upper for word in SENSITIVE_KEY_WORDS)
                and val
                and not _is_env_reference(val)
            ):
                findings.append(
                    Finding(
                        rule_id="MCP-001",
                        severity="CRITICAL",
                        server=server_name,
                        message=f"Hardcoded secret detected in env variable '{k}'.",
                        remediation="Inject secrets at runtime via environment variable references instead of plaintext config.",
                    )
                )

        for arg in args:
            if _looks_like_secret(arg):
                findings.append(
                    Finding(
                        rule_id="MCP-001",
                        severity="CRITICAL",
                        server=server_name,
                        message="Hardcoded secret pattern detected in command arguments.",
                        remediation="Remove secrets from CLI arguments and pass them via scoped runtime environment variables.",
                    )
                )

        # MCP-002: Dangerous shell binaries or bypass flags
        base_cmd = command.split("/")[-1].split("\\")[-1].lower()
        if base_cmd in DANGEROUS_COMMANDS:
            findings.append(
                Finding(
                    rule_id="MCP-002",
                    severity="HIGH",
                    server=server_name,
                    message=f"Direct shell or privileged binary '{command}' configured as MCP command.",
                    remediation="Invoke a specific, least-privilege executable instead of a general-purpose shell.",
                )
            )

        for arg in args:
            for flag in DANGEROUS_FLAGS:
                if flag in arg:
                    findings.append(
                        Finding(
                            rule_id="MCP-002",
                            severity="HIGH",
                            server=server_name,
                            message=f"Permission-bypass flag '{flag}' detected in arguments.",
                            remediation="Remove permissive bypass flags and enforce explicit tool-level approvals.",
                        )
                    )

        # MCP-003: Overly broad filesystem mounts
        for arg in args:
            if arg.strip() in BROAD_PATHS:
                findings.append(
                    Finding(
                        rule_id="MCP-003",
                        severity="HIGH",
                        server=server_name,
                        message=f"Overly broad filesystem path '{arg}' exposed to MCP server.",
                        remediation="Scope filesystem access to a dedicated, least-privilege project directory.",
                    )
                )

        # MCP-004: Unpinned package execution (npx / uvx)
        if base_cmd in {"npx", "uvx"}:
            pkg_args = [a for a in args if not a.startswith("-") and a not in BROAD_PATHS]
            if pkg_args:
                pkg = pkg_args[0]
                if base_cmd == "npx" and _is_unpinned_npm_pkg(pkg):
                    findings.append(
                        Finding(
                            rule_id="MCP-004",
                            severity="MEDIUM",
                            server=server_name,
                            message=f"Unpinned npx package '{pkg}' executes latest upstream code automatically.",
                            remediation="Pin an explicit package version (e.g., package@1.2.3) to prevent supply-chain drift.",
                        )
                    )
                elif base_cmd == "uvx" and "==" not in pkg and "@" not in pkg:
                    findings.append(
                        Finding(
                            rule_id="MCP-004",
                            severity="MEDIUM",
                            server=server_name,
                            message=f"Unpinned uvx package '{pkg}' executes latest upstream code automatically.",
                            remediation="Pin an explicit package version (e.g., package==1.2.3).",
                        )
                    )

        # MCP-005: Unencrypted remote HTTP endpoint
        if url.lower().startswith("http://") and not (
            url.lower().startswith("http://localhost")
            or url.lower().startswith("http://127.0.0.1")
        ):
            findings.append(
                Finding(
                    rule_id="MCP-005",
                    severity="MEDIUM",
                    server=server_name,
                    message=f"Unencrypted remote MCP endpoint '{url}'.",
                    remediation="Use HTTPS/TLS for all non-local MCP server connections.",
                )
            )

    return findings