import asyncio
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def call(session, tool, args=None):
    result = await session.call_tool(tool, args or {})
    print(f"\n{tool}({args or ''}) ->")
    texts = [c.text for c in result.content]
    if len(texts) > 1:
        # list wale tools (jaise list_tables) har item alag block mein dete hain
        print(texts)
    else:
        print(texts[0][:400])


async def main():
    params = StdioServerParameters(command=sys.executable, args=["sql_server.py"])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print("Tools:", [t.name for t in tools.tools])

            # normal tools
            await call(session, "list_tables")
            await call(session, "describe_table", {"table_name": "orders"})
            await call(session, "describe_table", {"table_name": "nahi_hai"})
            await call(session, "run_query",
                       {"sql": "SELECT city, COUNT(*) AS n FROM customers GROUP BY city"})

            # attack: guard ko ise Blocked karna chahiye
            await call(session, "run_query", {"sql": "DROP TABLE orders"})

            # timeout test: ye query kabhi khatam nahi hoti, ~2 second baad interrupt hogi
            await call(session, "run_query", {"sql":
                "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r) "
                "SELECT COUNT(*) FROM r"})

asyncio.run(main())