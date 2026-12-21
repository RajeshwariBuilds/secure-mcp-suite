import asyncio
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def call(session, tool, args=None):
    result = await session.call_tool(tool, args or {})
    print(f"\n{tool}({args or ''}) ->")
    texts = [c.text for c in result.content]
    print(texts if len(texts) > 1 else texts[0][:600])


async def main():
    params = StdioServerParameters(command=sys.executable, args=["docs_server.py"])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print("Tools:", [t.name for t in tools.tools])

            await call(session, "list_docs")
            await call(session, "search_docs", {"query": "how many days of paid leave", "top_k": 2})
            await call(session, "search_docs", {"query": "report a phishing email"})
            await call(session, "search_docs", {"query": "refund policy"})
            await call(session, "search_docs", {"query": "xyzabc qwerty"})
            await call(session, "search_docs", {"query": ""})

asyncio.run(main())