"""AutoFix must never write outside the project root."""
from backend.autofix_engine import AutoFixEngine


class _Agent:
    pass


def test_refuses_file_outside_project_root(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("password = 'secret'\n", encoding="utf-8")
    original = outside.read_text(encoding="utf-8")

    ok, msg = AutoFixEngine(_Agent()).apply_fix_to_file(
        outside, "password = 'secret'", "password = getenv('PW')",
        project_root=project,
    )
    assert ok is False
    assert "outside the project root" in msg
    assert outside.read_text(encoding="utf-8") == original


def test_refuses_symlink_escape(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("password = 'secret'\n", encoding="utf-8")
    link = project / "link.py"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        return  # symlinks unavailable on this platform
    original = outside.read_text(encoding="utf-8")

    ok, msg = AutoFixEngine(_Agent()).apply_fix_to_file(
        link, "password = 'secret'", "password = getenv('PW')",
        project_root=project,
    )
    assert ok is False
    assert "outside the project root" in msg
    assert outside.read_text(encoding="utf-8") == original


def test_applies_fix_inside_project_root(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    target = project / "app.py"
    target.write_text("x = eval(input())\n", encoding="utf-8")

    ok, msg = AutoFixEngine(_Agent()).apply_fix_to_file(
        target, "eval(input())", "int(input())", project_root=project,
    )
    assert ok is True, msg
    assert "int(input())" in target.read_text(encoding="utf-8")
