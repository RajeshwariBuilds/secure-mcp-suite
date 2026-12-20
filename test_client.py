import asyncio
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
    params = StdioServerParameters(command=sys.executable, args=["hello_server.py"])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print("Tools:", [t.name for t in tools.tools])
            r1 = await session.call_tool("add", {"a": 2, "b": 3})
            print("add(2, 3) =", r1.content[0].text)
            r2 = await session.call_tool("greet", {"name": "Rajeshwari"})
            print("greet =", r2.content[0].text)

asyncio.run(main())