import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")


def make_llm():
    """LLM_PROVIDER=ollama (default) ya groq. Model ka naam .env se badal sakte ho."""
    provider = os.getenv("LLM_PROVIDER", "ollama").lower()
    if provider == "ollama":
        from langchain_ollama import ChatOllama

        return ChatOllama(model=os.getenv("OLLAMA_MODEL", "llama3.2:3b"), temperature=0)
    if provider == "groq":
        from langchain_groq import ChatGroq

        return ChatGroq(model=os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile"), temperature=0)
    raise ValueError(f"Unknown LLM_PROVIDER: {provider} (ollama ya groq likho)")