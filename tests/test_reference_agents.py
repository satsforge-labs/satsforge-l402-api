"""Reference agent checks: syntax, HTTPS-only shared client and CLI argument handling."""

from __future__ import annotations

import ast
import importlib.util
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
AGENTS = (
    "domain_security_auditor.py",
    "competitor_changelog_monitor.py",
    "live_research_brief.py",
    "js_page_extractor.py",
)


def _load_example(name: str) -> Any:
    examples_dir = str(ROOT / "examples")
    if examples_dir not in sys.path:
        sys.path.insert(0, examples_dir)
    path = ROOT / "examples" / name
    spec = importlib.util.spec_from_file_location(f"example_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_four_reference_agents_exist_compile_and_use_shared_safe_client() -> None:
    shared = (ROOT / "examples" / "l402_client.py").read_text(encoding="utf-8")
    assert "follow_redirects=False" in shared
    assert "https" in shared.lower()
    assert "urllib.request" not in shared
    for agent in AGENTS:
        path = ROOT / "examples" / agent
        source = path.read_text(encoding="utf-8")
        compile(source, str(path), "exec")
        tree = ast.parse(source)
        assert "l402_client" in source and "PrepaidL402Client" in source, agent
        assert "urllib.request" not in source, agent
        assert "follow_redirects=True" not in source, agent
        for node in tree.body:
            if isinstance(node, ast.Import):
                assert all(alias.name.split(".")[0] != "requests" for alias in node.names), agent


def test_competitor_monitor_state_argument_is_not_treated_as_url() -> None:
    monitor = _load_example("competitor_changelog_monitor.py")
    urls, state_path = monitor.parse_cli_args(
        ["https://example.com/pricing", "--state", "state.json"]
    )
    assert urls == ["https://example.com/pricing"]
    assert state_path == Path("state.json")
    urls2, state_path2 = monitor.parse_cli_args(
        ["--state=custom.json", "https://example.com/a", "https://example.com/b"]
    )
    assert urls2 == ["https://example.com/a", "https://example.com/b"]
    assert state_path2 == Path("custom.json")
