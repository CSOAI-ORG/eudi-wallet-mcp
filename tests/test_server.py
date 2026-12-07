#!/usr/bin/env python3
"""Module & security smoke tests for eudi-wallet-mcp (compatible with unittest and pytest)."""
import os
import sys
import types
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

try:
    import mcp.server.fastmcp  # noqa: F401
except ImportError:
    mcp_mod = types.ModuleType("mcp")
    mcp_server_mod = types.ModuleType("mcp.server")
    fastmcp_mod = types.ModuleType("mcp.server.fastmcp")

    class _StubFastMCP:
        def __init__(self, name: str, instructions: str = ""):
            self.name = name

        def tool(self, **kwargs):
            def _decorator(fn):
                return fn
            return _decorator

        def run(self):
            return None

    fastmcp_mod.FastMCP = _StubFastMCP
    mcp_server_mod.fastmcp = fastmcp_mod
    mcp_mod.server = mcp_server_mod
    sys.modules["mcp"] = mcp_mod
    sys.modules["mcp.server"] = mcp_server_mod
    sys.modules["mcp.server.fastmcp"] = fastmcp_mod


class TestServerModule(unittest.TestCase):
    def test_server_module_imports(self):
        import server
        self.assertIsNotNone(server)

    def test_mcp_object_exists(self):
        import server
        self.assertTrue(hasattr(server, "mcp"))

    def test_main_function(self):
        import server
        self.assertTrue(callable(getattr(server, "main", None)))

    def test_no_hardcoded_secrets(self):
        with open(os.path.join(REPO_ROOT, "server.py"), encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn("sk_live_", content)
        self.assertNotIn("sk_test_", content)


if __name__ == "__main__":
    unittest.main()
