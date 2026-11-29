import ast
from pathlib import Path
from datetime import datetime

source = Path("app.py").read_text(encoding="utf-8-sig")
tree = ast.parse(source)

function = next(
    node for node in tree.body
    if isinstance(node, ast.FunctionDef)
    and node.name == "mark_attendance"
)

module = ast.Module(body=[function], type_ignores=[])
ast.fix_missing_locations(module)

def test_real_attendance_function():
    records = []
    events = []

    def read_rows():
        return [row.copy() for row in records]

    def write_rows(rows):
        records[:] = [row.copy() for row in rows]

    def log_event(event, message):
        events.append((event, message))

    namespace = {
        "datetime": datetime,
        "read_attendance_rows": read_rows,
        "write_attendance_rows": write_rows,
        "log_security_event": log_event,
    }

    exec(
        compile(module, "app.py", "exec"),
        namespace
    )

    mark = namespace["mark_attendance"]

    assert mark("JUDE") is True
    assert mark("JUDE") is False
    assert mark("jude") is False
    assert mark("TEST_USER") is True

    assert len(records) == 3
    assert len(events) == 2

