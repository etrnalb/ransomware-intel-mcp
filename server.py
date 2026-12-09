#!/usr/bin/env python3
"""MCP server exposing Ransomware.live's threat-intel API as tools.

See README.md for setup and the data's usage terms. Run directly for
stdio transport (the default Claude Desktop / Claude Code expect):

    python3 server.py
"""
from mcp.server.mcpserver import MCPServer

import tools

mcp = MCPServer(
    name="ransomware-intel",
    instructions=(
        "Tools for looking up ransomware and cyberattack disclosures from Ransomware.live. "
        "Data is for personal, non-commercial threat-intel lookups; see this server's README "
        "for the full usage terms. Every result includes an 'attribution' field - keep it "
        "when you quote the data."
    ),
)

for fn in (
    tools.recent_ransomware_victims,
    tools.search_ransomware_victims,
    tools.list_ransomware_groups,
    tools.list_ransomware_sectors,
    tools.ransomware_group_info,
    tools.ransomware_group_victims,
    tools.ransomware_victims_by_country,
    tools.ransomware_victims_by_sector,
    tools.ransomware_victims_by_month,
    tools.recent_cyberattacks,
    tools.cyberattacks_by_country,
    tools.national_cert_contact,
    tools.ransomware_group_yara_rules,
):
    mcp.add_tool(fn)

if __name__ == "__main__":
    mcp.run()
