"""MCP sign-in through OAuth (1.8.0, ASM-18): Access-owned rules.

ASM is a small OAuth 2.1 authorization server for exactly one resource,
`PUBLIC_URL + "/mcp"`. Everything outside Access uses the package root
(`another_s3_manager.access`), never these modules.
"""
