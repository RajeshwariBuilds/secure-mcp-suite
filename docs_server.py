import math
import re
from collections import Counter
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("docs-server")

DOCS_DIR = Path(__file__).resolve().parent / "docs"
MAX_QUERY = 200
MAX_TOP_K = 5
STOPWORDS = {"the", "a", "an", "is", "are", "of", "to", "in", "and", "or", "for",
             "on", "how", "what", "do", "i", "my", "can", "be", "with", "it"}
TOKEN = re.compile(r"[a-z0-9]+")


def tokenize(text: str) -> list[str]:
    return [t for t in TOKEN.findall(text.lower()) if t not in STOPWORDS]


def build_chunks() -> list[dict]:
    """Har .md/.txt file ko paragraphs mein todta hai (heading ke saath)."""
    chunks = []
    for path in sorted(DOCS_DIR.glob("*")):
        if path.suffix.lower() not in (".md", ".txt"):
            continue
        heading = path.stem
        for block in path.read_text(encoding="utf-8").split("\n\n"):
            block = block.strip()
            if not block:
                continue
            if block.startswith("#"):
                first, _, rest = block.partition("\n")
                heading = first.lstrip("# ").strip()
                block = rest.strip()
                if not block:
                    continue
            chunks.append({"source": path.name, "heading": heading, "text": block})
    return chunks


CHUNKS = build_chunks()
TOKENS = [tokenize(c["heading"] + " " + c["text"]) for c in CHUNKS]
DOC_FREQ = Counter(t for toks in TOKENS for t in set(toks))
AVG_LEN = sum(len(t) for t in TOKENS) / max(len(TOKENS), 1)


def bm25(query_tokens: list[str], idx: int, k1: float = 1.5, b: float = 0.75) -> float:
    toks = TOKENS[idx]
    tf = Counter(toks)
    n = len(CHUNKS)
    score = 0.0
    for q in query_tokens:
        if q not in tf:
            continue
        idf = math.log(1 + (n - DOC_FREQ[q] + 0.5) / (DOC_FREQ[q] + 0.5))
        score += idf * tf[q] * (k1 + 1) / (tf[q] + k1 * (1 - b + b * len(toks) / AVG_LEN))
    return score


@mcp.tool()
def list_docs() -> list[str]:
    """Available documents ke naam batata hai."""
    return sorted({c["source"] for c in CHUNKS})


@mcp.tool()
def search_docs(query: str, top_k: int = 3) -> dict:
    """Documents mein keyword search karta hai aur sources ke saath passages lautata hai."""
    query = query.strip()
    if not query or len(query) > MAX_QUERY:
        return {"error": f"query 1 se {MAX_QUERY} characters ke beech honi chahiye"}
    top_k = max(1, min(top_k, MAX_TOP_K))

    q_tokens = tokenize(query)
    scored = [(bm25(q_tokens, i), i) for i in range(len(CHUNKS))]
    scored = [(s, i) for s, i in scored if s > 0]
    scored.sort(reverse=True)

    results = [
        {
            "source": CHUNKS[i]["source"],
            "heading": CHUNKS[i]["heading"],
            "score": round(s, 3),
            "passage": CHUNKS[i]["text"],
        }
        for s, i in scored[:top_k]
    ]
    if not results:
        return {"query": query, "results": [], "message": "Koi relevant passage nahi mila"}
    return {"query": query, "results": results}


if __name__ == "__main__":
    mcp.run()
    