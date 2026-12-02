"""Safe AST-Based Python Source Protector & Minifier.
Performs clean source-level AST transformations while preserving runtime behavior:
  - Symbol renaming (local/global variables, functions, classes, parameters)
  - Docstring & comment removal
  - String literal encoding (per-literal XOR key + inline decoder)
  - Integer & boolean constant expression encoding
  - Functional verification check (compile + isolated runtime test)
Note: Does NOT include anti-debug, anti-decompile crash traps, or binary stub packing.
"""

from __future__ import annotations

import ast
import builtins
import io
import keyword
import os
import secrets
import string
import traceback
from contextlib import redirect_stdout
from dataclasses import dataclass
from typing import Any

_BUILTINS = set(dir(builtins)) | set(keyword.kwlist) | {
    "__name__", "__main__", "__file__", "__doc__", "__package__", "__spec__",
    "__init__", "__str__", "__repr__", "__len__", "__iter__", "__next__",
    "__enter__", "__exit__", "__getitem__", "__setitem__", "__call__",
    "self", "cls", "args", "kwargs",
}


def _gen_ident(used: set[str], length: int = 12) -> str:
    chars = string.ascii_letters + string.digits + "_"
    while True:
        name = "_" + secrets.choice(string.ascii_letters) + "".join(secrets.choice(chars) for _ in range(length - 2))
        if name not in used and name not in _BUILTINS:
            used.add(name)
            return name


class _DocstringStripper(ast.NodeTransformer):
    def _strip_body(self, body: list[ast.stmt]) -> list[ast.stmt]:
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            body = body[1:] or [ast.Pass()]
        return body

    def visit_Module(self, node: ast.Module):
        self.generic_visit(node)
        node.body = self._strip_body(node.body)
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self.generic_visit(node)
        node.body = self._strip_body(node.body)
        return node

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self.generic_visit(node)
        node.body = self._strip_body(node.body)
        return node

    def visit_ClassDef(self, node: ast.ClassDef):
        self.generic_visit(node)
        node.body = self._strip_body(node.body)
        return node


class _SymbolCollector(ast.NodeVisitor):
    """Collect module-defined names & external imported names safely."""

    def __init__(self) -> None:
        self.defined: set[str] = set()
        self.external: set[str] = set()
        self.kwarg_names: set[str] = set()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            top = alias.asname or alias.name.split(".")[0]
            self.external.add(top)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            name = alias.asname or alias.name
            if name != "*":
                self.external.add(name)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if not (node.name.startswith("__") and node.name.endswith("__")):
            self.defined.add(node.name)
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            if arg.arg not in ("self", "cls"):
                self.defined.add(arg.arg)
        if node.args.vararg:
            self.defined.add(node.args.vararg.arg)
        if node.args.kwarg:
            self.defined.add(node.args.kwarg.arg)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        if not (node.name.startswith("__") and node.name.endswith("__")):
            self.defined.add(node.name)
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            if arg.arg not in ("self", "cls"):
                self.defined.add(arg.arg)
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.defined.add(node.name)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Store):
            self.defined.add(node.id)

    def visit_Call(self, node: ast.Call) -> None:
        for kw in node.keywords:
            if kw.arg:
                self.kwarg_names.add(kw.arg)
        self.generic_visit(node)


class _SymbolRenamer(ast.NodeTransformer):
    def __init__(self, mapping: dict[str, str]) -> None:
        self.mapping = mapping

    def _map(self, name: str) -> str:
        return self.mapping.get(name, name)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        node.name = self._map(node.name)
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            arg.arg = self._map(arg.arg)
        if node.args.vararg:
            node.args.vararg.arg = self._map(node.args.vararg.arg)
        if node.args.kwarg:
            node.args.kwarg.arg = self._map(node.args.kwarg.arg)
        self.generic_visit(node)
        return node

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        node.name = self._map(node.name)
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            arg.arg = self._map(arg.arg)
        self.generic_visit(node)
        return node

    def visit_ClassDef(self, node: ast.ClassDef):
        node.name = self._map(node.name)
        self.generic_visit(node)
        return node

    def visit_Name(self, node: ast.Name):
        node.id = self._map(node.id)
        return node

    def visit_Attribute(self, node: ast.Attribute):
        # Only transform the base expression, NOT external attribute names (unless defined internally? Safe to keep attr names intact!)
        node.value = self.visit(node.value)
        return node

    def visit_Global(self, node: ast.Global):
        node.names = [self._map(n) for n in node.names]
        return node

    def visit_Nonlocal(self, node: ast.Nonlocal):
        node.names = [self._map(n) for n in node.names]
        return node


class _StringEncoder(ast.NodeTransformer):
    """Encode string constants as XOR byte-literal lambdas (skipping f-string JoinedStr parts)."""

    def visit_JoinedStr(self, node: ast.JoinedStr):
        # Do not corrupt f-string raw Constant pieces inside JoinedStr
        for val in node.values:
            if isinstance(val, ast.FormattedValue):
                val.value = self.visit(val.value)
        return node

    def visit_Constant(self, node: ast.Constant):
        if isinstance(node.value, str) and len(node.value) > 0:
            raw = node.value.encode("utf-8")
            key = os.urandom(min(16, max(4, len(raw))))
            enc = bytes(raw[i] ^ key[i % len(key)] for i in range(len(raw)))
            expr = ast.parse(
                f"(lambda k, d: bytes(a ^ k[i % len(k)] for i, a in enumerate(d)).decode('utf-8'))({key!r}, {enc!r})",
                mode="eval",
            ).body
            return ast.copy_location(expr, node)
        return node


class _NumberAndBoolEncoder(ast.NodeTransformer):
    """Replace integer and boolean constants with equivalent arithmetic/comparison ASTs."""

    def visit_JoinedStr(self, node: ast.JoinedStr):
        for val in node.values:
            if isinstance(val, ast.FormattedValue):
                val.value = self.visit(val.value)
        return node

    def visit_Constant(self, node: ast.Constant):
        if isinstance(node.value, bool):
            expr_str = "(1 == 1)" if node.value else "(1 == 2)"
            return ast.copy_location(ast.parse(expr_str, mode="eval").body, node)
        if isinstance(node.value, int) and -10_000_000 <= node.value <= 10_000_000:
            n = node.value
            r = secrets.randbelow(900) + 100
            m = secrets.randbelow(7) + 2
            # n == ((n + r) * m) // m - r -> exact identity!
            expr_str = f"((({n + r}) * {m}) // {m} - {r})"
            return ast.copy_location(ast.parse(expr_str, mode="eval").body, node)
        return node


@dataclass
class ProtectionOptions:
    strength: int = 3  # 1 (light) .. 6 (max safe AST protection)
    rename_symbols: bool = True
    encode_strings: bool = True
    encode_numbers: bool = True
    strip_docstrings: bool = True
    keep_exports: list[str] | None = None


def protect_python_source(source: str, options: ProtectionOptions | None = None) -> dict[str, Any]:
    """Apply safe multi-pass AST protection/minification to Python source code."""
    opts = options or ProtectionOptions()
    tree = ast.parse(source)
    strength = max(1, min(6, int(opts.strength)))

    passes_applied: list[str] = []

    if opts.strip_docstrings:
        tree = _DocstringStripper().visit(tree)
        passes_applied.append("Docstring & Comment Removal")

    if opts.rename_symbols and strength >= 1:
        collector = _SymbolCollector()
        collector.visit(tree)
        preserve = _BUILTINS | collector.external | collector.kwarg_names | set(opts.keep_exports or [])
        # Also preserve class methods/attributes referenced via self.X or obj.X
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                preserve.add(node.attr)
        used = set(preserve) | collector.defined
        mapping: dict[str, str] = {}
        for name in sorted(collector.defined):
            if name not in preserve and not (name.startswith("__") and name.endswith("__")):
                mapping[name] = _gen_ident(used, length=10 + strength)
        if mapping:
            tree = _SymbolRenamer(mapping).visit(tree)
            passes_applied.append(f"AST Symbol Renaming ({len(mapping)} symbols)")

    if opts.encode_strings and strength >= 2:
        tree = _StringEncoder().visit(tree)
        passes_applied.append("String Literal XOR Encoding")

    if opts.encode_numbers and strength >= 3:
        rounds = 2 if strength >= 5 else 1
        for _ in range(rounds):
            tree = _NumberAndBoolEncoder().visit(tree)
        passes_applied.append(f"Integer/Boolean AST Expansion (x{rounds})")

    ast.fix_missing_locations(tree)
    transformed = ast.unparse(tree)

    # Verify syntax compiles cleanly
    compile(transformed, "<protected>", "exec")

    return {
        "code": transformed,
        "passes": passes_applied,
        "original_len": len(source),
        "protected_len": len(transformed),
    }


def verify_runtime_equivalence(original_src: str, protected_src: str) -> dict[str, Any]:
    """Execute both snippets in isolated empty namespaces and compare stdout output."""
    def _run(code: str) -> tuple[bool, str, str]:
        buf = io.StringIO()
        ns: dict[str, Any] = {"__name__": "__main__"}
        try:
            with redirect_stdout(buf):
                exec(compile(code, "<verify>", "exec"), ns)
            return True, buf.getvalue(), ""
        except Exception:
            return False, buf.getvalue(), traceback.format_exc()

    ok1, out1, err1 = _run(original_src)
    ok2, out2, err2 = _run(protected_src)
    return {
        "original_ok": ok1,
        "protected_ok": ok2,
        "stdout_match": ok1 and ok2 and (out1 == out2),
        "original_stdout": out1,
        "protected_stdout": out2,
        "error": err2 or err1,
    }
