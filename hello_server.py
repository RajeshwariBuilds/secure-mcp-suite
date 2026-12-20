from mcp.server.fastmcp import FastMCP

mcp = FastMCP("hello")

@mcp.tool()
def add(a: int, b: int) -> int:
    """Do numbers ka sum."""
    return a + b

@mcp.tool()
def greet(name: str) -> str:
    """Naam se greeting."""
    return f"Hello, {name}!"

if __name__ == "__main__":
    mcp.run()