import argparse
import json
from pathlib import Path
import sys

from mcp_auditor.rules import SEVERITY_ORDER, audit_config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-auditor",
        description="Deterministic security and permission auditor for MCP server configurations.",
    )
    parser.add_argument("config_path", type=Path, help="Path to MCP JSON configuration file.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output findings as JSON.")
    parser.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "NONE"],
        default="HIGH",
        help="Minimum severity level that triggers exit code 1 (default: HIGH).",
    )
    args = parser.parse_args(argv)

    if not args.config_path.exists():
        print(f"Error: file not found: {args.config_path}", file=sys.stderr)
        return 2

    try:
        data = json.loads(args.config_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON in {args.config_path}: {exc}", file=sys.stderr)
        return 2

    findings = audit_config(data)

    if args.as_json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        if not findings:
            print(f"[PASS] No security issues found in {args.config_path}")
        else:
            print(f"Found {len(findings)} issue(s) in {args.config_path}:\n")
            for f in findings:
                print(f"[{f.severity}] {f.rule_id} ({f.server}): {f.message}")
                print(f"  Fix: {f.remediation}\n")

    if args.fail_on == "NONE":
        return 0

    threshold = SEVERITY_ORDER[args.fail_on]
    has_blocking = any(SEVERITY_ORDER[f.severity] >= threshold for f in findings)
    return 1 if has_blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())