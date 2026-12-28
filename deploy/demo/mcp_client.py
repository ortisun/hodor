"""Run with the Python MCP SDK 1.x. See docs/operations/mcp.md."""
import asyncio
import json
import os
from urllib.parse import urlsplit

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def main():
    endpoint = os.environ["HODOR_MCP_URL"]
    address = urlsplit(endpoint)
    loopback = address.hostname in ("localhost", "127.0.0.1", "::1")
    if address.scheme != "https" and not (loopback and address.scheme == "http"):
        raise ValueError("MCP requires HTTPS outside loopback")
    if address.username or address.password or address.query or address.fragment:
        raise ValueError("Use the endpoint without credentials, query or fragment")
    headers = {"Authorization": "Bearer " + os.environ["HODOR_MCP_TOKEN"]}
    async with httpx.AsyncClient(headers=headers, follow_redirects=False) as http:
        async with streamable_http_client(endpoint, http_client=http) as (reader, writer, _):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                tools = {tool.name for tool in (await session.list_tools()).tools}
                print("Available tools", sorted(tools))
                if "hodor_whoami" in tools:
                    identity = await session.call_tool("hodor_whoami", {})
                    print(json.dumps(identity.structuredContent))
                if "hodor_check_access" in tools:
                    check = await session.call_tool("hodor_check_access", {
                        "resource_type": "invoice", "resource_id": "42", "action": "approve",
                    })
                    if check.isError or not check.structuredContent:
                        raise RuntimeError("The access check returned no decision")
                    print(json.dumps(check.structuredContent))


if __name__ == "__main__":
    asyncio.run(main())
