from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

SOURCES = (
    "request.args",
    "request.form",
    "request.json",
    "request.get_json()",
    "os.environ.get",
    "sys.argv",
)

SINKS = (
    "eval",
    "exec",
    "execute",
    "cursor.execute",
    "subprocess.call",
    "subprocess.run",
    "os.system",
    "open",
    "pickle.loads",
)


@dataclass(frozen=True)
class TaintIssue:
    source_line: int
    sink_line: int
    sink: str
    code_snippet: str


class TaintAnalyzer(ast.NodeVisitor):
    def __init__(self) -> None:
        self.tainted_variables: set[str] = set()
        self.issues: list[TaintIssue] = []

    def _expr_text(self, node: ast.AST) -> str:
        try:
            return ast.unparse(node)
        except ValueError:
            return ""

    def _is_source_expr(self, node: ast.AST) -> bool:
        expr = self._expr_text(node)
        return any(source in expr for source in SOURCES)

    def _is_tainted(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.tainted_variables
        if self._is_source_expr(node):
            return True
        return any(self._is_tainted(child) for child in ast.iter_child_nodes(node))

    def _call_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = self._call_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def visit_Assign(self, node: ast.Assign) -> None:  # noqa: N802
        if self._is_tainted(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.tainted_variables.add(target.id)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        sink_name = self._call_name(node.func)
        if any(sink in sink_name for sink in SINKS):
            for arg in node.args:
                if self._is_tainted(arg):
                    self.issues.append(
                        TaintIssue(
                            source_line=getattr(arg, "lineno", 0),
                            sink_line=getattr(node, "lineno", 0),
                            sink=sink_name,
                            code_snippet=self._expr_text(node),
                        )
                    )
        self.generic_visit(node)


def analyze_python_file(path: Path) -> list[TaintIssue]:
    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return []

    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []

    analyzer = TaintAnalyzer()
    analyzer.visit(tree)
    return analyzer.issues
