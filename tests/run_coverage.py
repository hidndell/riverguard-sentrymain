"""
Zero-dependency exact line-coverage runner for app.py using Python's built-in
sys.settrace + ast statement analyzer (works identically offline or alongside pytest-cov).
"""
import ast
import os
import sys
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_FILE = os.path.normcase(os.path.abspath(os.path.join(ROOT_DIR, "app.py")))


def get_executable_lines(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        source = f.read()
    tree = ast.parse(source, filename=filepath)
    exec_lines = set()
    skip_lines = set()

    for node in ast.walk(tree):
        # Skip `if __name__ == '__main__':` entrypoint block
        if isinstance(node, ast.If):
            test = node.test
            if (
                isinstance(test, ast.Compare)
                and isinstance(test.left, ast.Name)
                and test.left.id == "__name__"
            ):
                for sub in ast.walk(node):
                    if hasattr(sub, "lineno"):
                        skip_lines.add(sub.lineno)
        # Skip standalone docstrings
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str):
                for ln in range(node.body[0].lineno, getattr(node.body[0], "end_lineno", node.body[0].lineno) + 1):
                    skip_lines.add(ln)

    stmt_types = (
        ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Return, ast.Raise,
        ast.Assert, ast.Delete, ast.Import, ast.ImportFrom, ast.Global,
        ast.Nonlocal, ast.Expr, ast.If, ast.For, ast.While, ast.With,
        ast.Try, ast.FunctionDef, ast.ClassDef, ast.Break, ast.Continue, ast.Pass,
    )
    for node in ast.walk(tree):
        if isinstance(node, stmt_types) and hasattr(node, "lineno"):
            if node.lineno not in skip_lines:
                exec_lines.add(node.lineno)
    return exec_lines


def main():
    executed = set()

    def tracer(frame, event, arg):
        if event == "line":
            fname = os.path.normcase(os.path.abspath(frame.f_code.co_filename))
            if fname == APP_FILE:
                executed.add(frame.f_lineno)
        return tracer

    # Trace both initial import of app.py and full unit test execution
    sys.path.insert(0, ROOT_DIR)
    sys.settrace(tracer)
    try:
        if "app" in sys.modules:
            del sys.modules["app"]
        import app  # noqa: F401
        suite = unittest.defaultTestLoader.discover(os.path.join(ROOT_DIR, "tests"), pattern="test_*.py")
        runner = unittest.TextTestRunner(verbosity=2)
        result = runner.run(suite)
    finally:
        sys.settrace(None)

    exec_lines = get_executable_lines(APP_FILE)
    hit_lines = exec_lines & executed
    missed_lines = sorted(exec_lines - executed)
    pct = (len(hit_lines) / len(exec_lines) * 100.0) if exec_lines else 0.0

    print("\n" + "=" * 68)
    print(f"UNIT TEST COVERAGE REPORT FOR app.py")
    print("=" * 68)
    print(f"Executable statements : {len(exec_lines)}")
    print(f"Executed statements   : {len(hit_lines)}")
    print(f"Missed statements     : {len(missed_lines)}")
    print(f"Line Coverage         : {pct:.2f}% (Target >= 90.00%)")
    if missed_lines:
        print(f"Missed line numbers   : {missed_lines}")
    print("=" * 68)

    if not result.wasSuccessful() or pct < 90.0:
        sys.exit(1)


if __name__ == "__main__":
    main()
