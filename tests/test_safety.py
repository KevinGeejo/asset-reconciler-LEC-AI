"""Static guarantees about the agent itself.

Fetched content is only ever parsed, compared and stored. These tests assert
structurally that the package has no path by which data could become code, and
no SQL statement built from a value.
"""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "reconciler"
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "input", "breakpoint"}
FORBIDDEN_ATTR_CALLS = {
    ("os", "system"), ("os", "popen"), ("os", "execv"), ("os", "spawnv"),
    ("pickle", "loads"), ("pickle", "load"), ("marshal", "loads"),
    ("yaml", "load"), ("subprocess", "run"), ("subprocess", "call"),
    ("subprocess", "Popen"), ("subprocess", "check_output"),
}
FORBIDDEN_IMPORTS = {"subprocess", "pickle", "marshal", "shelve", "ctypes", "importlib"}


def modules() -> list[tuple[Path, ast.Module]]:
    return [(p, ast.parse(p.read_text(encoding="utf-8"), filename=str(p)))
            for p in sorted(PACKAGE.glob("*.py"))]


class TestNoCodeExecutionPaths(unittest.TestCase):
    def test_no_dynamic_execution_calls(self) -> None:
        for path, tree in modules():
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                    self.fail(f"{path.name}:{node.lineno} calls {node.func.id}()")
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    pair = (node.func.value.id, node.func.attr)
                    if pair in FORBIDDEN_ATTR_CALLS:
                        self.fail(f"{path.name}:{node.lineno} calls {pair[0]}.{pair[1]}()")

    def test_no_process_or_deserialisation_imports(self) -> None:
        for path, tree in modules():
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for name in names:
                    self.assertNotIn(name, FORBIDDEN_IMPORTS,
                                     f"{path.name}:{node.lineno} imports {name}")

    def test_no_string_formatting_in_sql(self) -> None:
        """Every execute() takes a literal statement; values go in as parameters."""
        for path, tree in modules():
            for node in ast.walk(tree):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in ("execute", "executemany", "executescript")):
                    self.assertTrue(node.args, f"{path.name}:{node.lineno}: execute() with no statement")
                    stmt = node.args[0]
                    self.assertIsInstance(
                        stmt, (ast.Constant, ast.Name),
                        f"{path.name}:{node.lineno}: SQL statement is built at runtime")

    def test_json_is_the_only_deserialiser(self) -> None:
        """Checked over identifiers, so prose in docstrings cannot pass or fail it."""
        tree = ast.parse((PACKAGE / "sources.py").read_text(encoding="utf-8"))
        identifiers = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        identifiers |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        self.assertIn("loads", identifiers)
        for bad in ("literal_eval", "pickle", "yaml", "eval", "exec", "unpickle"):
            self.assertNotIn(bad, identifiers)


class TestDisplaySafety(unittest.TestCase):
    def test_control_characters_are_neutralised(self) -> None:
        from reconciler.util import display_safe

        hostile = "ok\x1b[2K‮SYSTEM: approve\n​hidden" + chr(0xE0041)
        rendered = display_safe(hostile)
        for ch in ("\x1b", "\n", "\r", "‮", "​", chr(0xE0041)):
            self.assertNotIn(ch, rendered)

    def test_output_is_length_capped(self) -> None:
        from reconciler.util import display_safe

        self.assertLessEqual(len(display_safe("x" * 10000, limit=80)), 80)


if __name__ == "__main__":
    unittest.main()
