"""Runtime code-integrity guard tests."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app import integrity

SECRET = "integrity-test-signing-secret"


def _build_project(tmp_path: Path) -> SimpleNamespace:
    app_dir = tmp_path / "app"
    nested = app_dir / "nested"
    nested.mkdir(parents=True)
    (app_dir / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
    (nested / "mod.py").write_text("def answer():\n    return 42\n", encoding="utf-8")
    (tmp_path / "mcp_server.py").write_text("def main():\n    return 0\n", encoding="utf-8")
    manifest_path = tmp_path / integrity.MANIFEST_FILENAME
    integrity.generate_manifest(root=tmp_path, manifest_path=manifest_path, secret=SECRET)
    return SimpleNamespace(root=tmp_path, manifest_path=manifest_path)


def test_repository_protected_sources_are_lf_and_gitattributes_pins_it() -> None:
    root = Path(__file__).resolve().parent.parent
    attributes = (root / ".gitattributes").read_text(encoding="utf-8").splitlines()
    assert "*.py text eol=lf" in attributes
    for relative in integrity._collect_sources(root):
        assert b"\r" not in (root / relative).read_bytes(), relative


def test_clean_codebase_passes_verification(tmp_path: Path) -> None:
    project = _build_project(tmp_path)
    assert (
        integrity.verify_integrity(
            root=project.root,
            manifest_path=project.manifest_path,
            secret=SECRET,
            enforce=True,
        )
        is True
    )
    manifest = json.loads(project.manifest_path.read_text(encoding="utf-8"))
    assert manifest["version"] == 1
    assert manifest["algorithm"] == "sha256"
    assert list(manifest["files"]) == [
        "app/__init__.py",
        "app/nested/mod.py",
        "mcp_server.py",
    ]
    assert len(manifest["signature"]) == 64
    assert all(len(digest) == 64 for digest in manifest["files"].values())


def test_signing_is_deterministic_and_uses_env_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _build_project(tmp_path)
    first = json.loads(project.manifest_path.read_text(encoding="utf-8"))
    integrity.generate_manifest(root=project.root, manifest_path=project.manifest_path, secret=SECRET)
    second = json.loads(project.manifest_path.read_text(encoding="utf-8"))
    assert first == second

    monkeypatch.delenv("INTEGRITY_SECRET", raising=False)
    monkeypatch.setenv("L402_SECRET_KEY", "fallback-secret")
    env_manifest_path = project.root / "env.manifest.json"
    env_manifest = integrity.generate_manifest(
        root=project.root, manifest_path=env_manifest_path, secret=None
    )
    assert env_manifest["files"] == first["files"]
    assert (
        integrity.verify_integrity(
            root=project.root,
            manifest_path=env_manifest_path,
            secret=None,
            enforce=True,
        )
        is True
    )
    assert integrity.generate_manifest(
        root=project.root, manifest_path=env_manifest_path, secret="override"
    )["signature"] != env_manifest["signature"]


@pytest.mark.parametrize(
    "relative_path",
    ["app/__init__.py", "app/nested/mod.py", "mcp_server.py"],
)
def test_one_byte_change_any_protected_py_file_exits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], relative_path: str
) -> None:
    project = _build_project(tmp_path)
    target = project.root / relative_path
    target.write_bytes(target.read_bytes() + b" ")
    with pytest.raises(SystemExit) as exc_info:
        integrity.verify_integrity(
            root=project.root,
            manifest_path=project.manifest_path,
            secret=SECRET,
            enforce=True,
        )
    assert exc_info.value.code == 1
    assert "CRITICAL SECURITY ALERT" in capsys.readouterr().err


def test_added_unauthorized_py_file_exits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _build_project(tmp_path)
    (project.root / "app" / "extra.py").write_text("INJECTED = True\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        integrity.verify_integrity(
            root=project.root,
            manifest_path=project.manifest_path,
            secret=SECRET,
            enforce=True,
        )
    assert exc_info.value.code == 1
    stderr = capsys.readouterr().err
    assert "CRITICAL SECURITY ALERT" in stderr
    assert "unauthorized source file" in stderr


def test_tampered_manifest_digest_and_signature_exit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _build_project(tmp_path)
    manifest: dict[str, Any] = json.loads(project.manifest_path.read_text(encoding="utf-8"))
    original = json.loads(json.dumps(manifest))

    manifest["files"]["app/__init__.py"] = "0" * 64
    project.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        integrity.verify_integrity(
            root=project.root,
            manifest_path=project.manifest_path,
            secret=SECRET,
            enforce=True,
        )
    assert exc_info.value.code == 1

    tampered_signature = dict(original)
    tampered_signature["signature"] = (
        "0" if original["signature"][0] != "0" else "1"
    ) + original["signature"][1:]
    project.manifest_path.write_text(json.dumps(tampered_signature), encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        integrity.verify_integrity(
            root=project.root,
            manifest_path=project.manifest_path,
            secret=SECRET,
            enforce=True,
        )
    assert exc_info.value.code == 1
    assert "CRITICAL SECURITY ALERT" in capsys.readouterr().err


def test_missing_manifest_and_missing_secret_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _build_project(tmp_path)
    project.manifest_path.unlink()
    with pytest.raises(SystemExit) as exc_info:
        integrity.verify_integrity(
            root=project.root,
            manifest_path=project.manifest_path,
            secret=SECRET,
            enforce=True,
        )
    assert exc_info.value.code == 1

    fresh_root = tmp_path / "fresh"
    fresh_app = fresh_root / "app"
    fresh_app.mkdir(parents=True)
    (fresh_app / "main.py").write_text("READY = True\n", encoding="utf-8")
    integrity.generate_manifest(
        root=fresh_root,
        manifest_path=fresh_root / integrity.MANIFEST_FILENAME,
        secret=SECRET,
    )
    monkeypatch.delenv("INTEGRITY_SECRET", raising=False)
    monkeypatch.delenv("L402_SECRET_KEY", raising=False)
    with pytest.raises(SystemExit) as exc_info:
        integrity.verify_integrity(
            root=fresh_root,
            manifest_path=fresh_root / integrity.MANIFEST_FILENAME,
            secret="",
            enforce=True,
        )
    assert exc_info.value.code == 1
    assert (
        integrity.verify_integrity(
            root=fresh_root,
            manifest_path=fresh_root / integrity.MANIFEST_FILENAME,
            secret="",
            enforce=False,
        )
        is True
    )
    assert (
        integrity.verify_integrity(
            root=fresh_root,
            manifest_path=fresh_root / integrity.MANIFEST_FILENAME,
            secret=SECRET,
            enforce=True,
        )
        is True
    )
