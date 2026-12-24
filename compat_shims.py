"""Fallbacks: agar koi compiled (native) library Windows Application Control se block ho,
to uski jagah chhota pure-Python version lagao.

- uuid_utils  -> sirf uuid7() chahiye (langchain-core, langsmith)
- meteorjson  -> sirf loads/dumps/JSONDecodeError + 2 option constants chahiye (langgraph-sdk)

Is file ko langchain/langgraph ke imports se PEHLE import karo (agent.py aur test_agent.py
mein sabse upar). Jahan native files chalti hain (Linux, Colab), wahan asli packages hi
use hote hain, ye shims tab lagte hi nahi."""
import json as _json
import os
import sys
import time
import types
import uuid

# ---------------------------------------------------------------- uuid_utils
try:
    import uuid_utils.compat  # noqa: F401
except ImportError:

    def _uuid7(timestamp=None, nanos=None):
        if timestamp is None:
            ms = time.time_ns() // 1_000_000
        else:
            ms = int(timestamp) * 1000 + int(nanos or 0) // 1_000_000
        rand = int.from_bytes(os.urandom(10), "big")  # 80 random bits
        value = (
            ((ms & ((1 << 48) - 1)) << 80)
            | (0x7 << 76)
            | (((rand >> 62) & 0xFFF) << 64)
            | (0b10 << 62)
            | (rand & ((1 << 62) - 1))
        )
        return uuid.UUID(int=value)

    _uu = types.ModuleType("uuid_utils")
    _uu_compat = types.ModuleType("uuid_utils.compat")
    _uu_compat.uuid7 = _uuid7
    _uu.compat = _uu_compat
    _uu.uuid7 = _uuid7
    _uu.__path__ = []
    sys.modules["uuid_utils"] = _uu
    sys.modules["uuid_utils.compat"] = _uu_compat

# --------------------------------------------------------------- meteorjson
try:
    import meteorjson  # noqa: F401
except ImportError:

    def _dumps(obj, /, default=None, option=None):
        return _json.dumps(obj, default=default, ensure_ascii=False,
                           separators=(",", ":")).encode("utf-8")

    def _loads(data, /):
        if isinstance(data, (bytes, bytearray, memoryview)):
            data = bytes(data).decode("utf-8")
        return _json.loads(data)

    _mj = types.ModuleType("meteorjson")
    _mj.dumps = _dumps
    _mj.loads = _loads
    _mj.JSONDecodeError = _json.JSONDecodeError
    _mj.OPT_NON_STR_KEYS = 1
    _mj.OPT_SERIALIZE_NUMPY = 4
    # Fragment jaan-boojhkar nahi diya: langsmith ko ImportError mile aur wo apna
    # fallback use kare (usme secret redaction waghera hai).
    sys.modules["meteorjson"] = _mj