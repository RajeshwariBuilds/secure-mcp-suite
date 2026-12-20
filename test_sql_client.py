import asyncio
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def call(session, tool, args=None):
    result = await session.call_tool(tool, args or {})
    print(f"\n{tool}({args or ''}) ->")
    print(result.content[0].text[:400])


async def main():
    params = StdioServerParameters(command=sys.executable, args=["sql_server.py"])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print("Tools:", [t.name for t in tools.tools])

            await call(session, "list_tables")
            await call(session, "describe_table", {"table_name": "orders"})
            await call(session, "describe_table", {"table_name": "nahi_hai"})
            await call(session, "run_query",
                       {"sql": "SELECT city, COUNT(*) AS n FROM customers GROUP BY city"})
            # write try karo: read-only mode ki wajah se fail hona chahiye
            await call(session, "run_query", {"sql": "DROP TABLE orders"})

asyncio.run(main())