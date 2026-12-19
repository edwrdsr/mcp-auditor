import json
from pathlib import Path
import unittest

from mcp_auditor.rules import audit_config


class TestMcpAuditorRules(unittest.TestCase):
    def test_sample_bad_config_triggers_all_rules(self) -> None:
        sample = Path(__file__).parent / "sample_bad.json"
        config = json.loads(sample.read_text(encoding="utf-8"))
        findings = audit_config(config)
        rule_ids = {f.rule_id for f in findings}

        self.assertIn("MCP-001", rule_ids)
        self.assertIn("MCP-002", rule_ids)
        self.assertIn("MCP-003", rule_ids)
        self.assertIn("MCP-004", rule_ids)
        self.assertIn("MCP-005", rule_ids)

    def test_clean_config_passes(self) -> None:
        clean_config = {
            "mcpServers": {
                "scoped-fs": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/srv/app/readonly"],
                    "env": {
                        "API_TOKEN": "${MCP_API_TOKEN}"
                    },
                },
                "remote-secure": {
                    "url": "https://mcp.internal.example.com/sse"
                },
            }
        }
        findings = audit_config(clean_config)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()