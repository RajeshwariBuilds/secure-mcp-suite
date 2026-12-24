import importlib

# Wo compiled (native) libraries jo langchain/langgraph ke saath aati hain.
MODULES = ["uuid_utils", "xxhash", "ormsgpack", "meteorjson", "orjson", "zstandard",
           "pydantic_core", "rpds", "cryptography", "yaml", "websockets"]

for name in MODULES:
    try:
        importlib.import_module(name)
        print(f"OK       {name}")
    except ModuleNotFoundError:
        print(f"MISSING  {name}  (install nahi hai, theek hai)")
    except Exception as e:
        print(f"BLOCKED  {name}: {str(e)[:90]}")