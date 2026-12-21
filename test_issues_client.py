import asyncio
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def call(session, tool, args=None):
    result = await session.call_tool(tool, args or {})
    print(f"\n{tool}({args or ''}) ->")
    print(result.content[0].text[:500])


async def main():
    params = StdioServerParameters(command=sys.executable, args=["issues_server.py"])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print("Tools:", [t.name for t in tools.tools])

            await call(session, "search_issues", {"query": "login"})
            await call(session, "search_issues", {"status": "closed"})
            await call(session, "read_issue", {"issue_id": 2})
            await call(session, "read_issue", {"issue_id": 99})

            # approval ke bina: sirf preview aana chahiye, kuch save nahi
            await call(session, "create_issue",
                       {"title": "Add CSV import", "body": "Users want CSV import."})
            await call(session, "search_issues", {"query": "csv import"})

            # approval ke saath: ab save hoga
            await call(session, "create_issue",
                       {"title": "Add CSV import", "body": "Users want CSV import.", "approved": True})
            await call(session, "search_issues", {"query": "csv import"})

asyncio.run(main())