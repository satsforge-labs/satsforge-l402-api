"""Cryptographic runtime code-integrity guard for application sources."""

import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

MANIFEST_FILENAME = "integrity.manifest.json"
MANIFEST_VERSION = 1
ALGORITHM = "sha256"
_PROTECTED_DIRECTORIES = ("app",)
_PROTECTED_FILES = ("mcp_server.py",)


def _project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _collect_sources(root: Path) -> list[str]:
    paths: set[str] = set()
    for directory in _PROTECTED_DIRECTORIES:
        base = root / directory
        if not base.is_dir():
            continue
        for path in base.rglob("*.py"):
            if path.is_file():
                paths.add(path.relative_to(root).as_posix())
    for filename in _PROTECTED_FILES:
        candidate = root / filename
        if candidate.is_file():
            paths.add(filename)
    return sorted(paths)


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def manifest_sha256(manifest_path: str | Path | None = None) -> str | None:
    """Return the SHA-256 of the manifest file itself (never a secret), or None when it is absent."""
    path = Path(manifest_path) if manifest_path is not None else _project_root() / MANIFEST_FILENAME
    try:
        if not path.is_file():
            return None
        return _hash_file(path)
    except OSError:
        return None


def _canonical(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _env_file_value(root: Path, name: str) -> str:
    env_path = root / ".env"
    if not env_path.is_file():
        return ""
    try:
        lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    value = ""
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].lstrip()
        key, _, raw = stripped.partition("=")
        if key.strip() != name:
            continue
        text = raw.strip()
        if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
            text = text[1:-1]
        value = text.strip()
    return value


def _resolve_secret(root: Path, secret: str | None) -> str:
    if secret is not None and str(secret).strip():
        return str(secret).strip()
    for name in ("INTEGRITY_SECRET", "L402_SECRET_KEY"):
        candidate = os.environ.get(name, "").strip()
        if candidate:
            return candidate
    for name in ("INTEGRITY_SECRET", "L402_SECRET_KEY"):
        candidate = _env_file_value(root, name)
        if candidate:
            return candidate
    return ""


def _sign_payload(payload: dict, secret: str) -> str:
    return hmac.new(
        secret.encode("utf-8"), _canonical(payload), hashlib.sha256
    ).hexdigest()


def generate_manifest(
    root: str | Path | None = None,
    manifest_path: str | Path | None = None,
    secret: str | None = None,
) -> dict:
    """Hash protected sources and write the signed integrity manifest."""
    base = Path(root) if root is not None else _project_root()
    target = Path(manifest_path) if manifest_path is not None else base / MANIFEST_FILENAME
    key = _resolve_secret(base, secret)
    if not key:
        raise RuntimeError(
            "No integrity signing secret configured (INTEGRITY_SECRET or L402_SECRET_KEY)."
        )
    files = {relative: _hash_file(base / relative) for relative in _collect_sources(base)}
    payload = {"version": MANIFEST_VERSION, "algorithm": ALGORITHM, "files": files}
    manifest = {**payload, "signature": _sign_payload(payload, key)}
    target.write_bytes(
        (json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    )
    return manifest


def _alert(message: str) -> None:
    sys.stderr.write(f"CRITICAL SECURITY ALERT: {message}\n")
    sys.stderr.flush()


def _fail(message: str) -> None:
    _alert(message)
    raise SystemExit(1)


def verify_integrity(
    root: str | Path | None = None,
    manifest_path: str | Path | None = None,
    secret: str | None = None,
    enforce: bool = True,
) -> bool:
    """Verify the manifest signature, every source hash and the protected file set."""
    if not enforce:
        return True
    base = Path(root) if root is not None else _project_root()
    target = Path(manifest_path) if manifest_path is not None else base / MANIFEST_FILENAME
    key = _resolve_secret(base, secret)
    if not key:
        _fail("integrity verification is enforced but no signing secret is configured.")
    if not target.is_file():
        _fail(f"integrity manifest is missing: {target.name}.")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        _fail("integrity manifest is unreadable or not valid JSON.")
    if not isinstance(raw, dict):
        _fail("integrity manifest has an invalid structure.")
    files = raw.get("files")
    signature = raw.get("signature")
    if (
        raw.get("version") != MANIFEST_VERSION
        or raw.get("algorithm") != ALGORITHM
        or not isinstance(files, dict)
        or not isinstance(signature, str)
    ):
        _fail("integrity manifest header or signature is malformed.")
    if any(not isinstance(rel, str) or not isinstance(digest, str) for rel, digest in files.items()):
        _fail("integrity manifest file table is malformed.")
    payload = {"version": raw["version"], "algorithm": raw["algorithm"], "files": files}
    expected_signature = _sign_payload(payload, key)
    if not hmac.compare_digest(expected_signature, signature):
        _fail("integrity manifest signature mismatch.")
    actual_paths = _collect_sources(base)
    expected_paths = sorted(files)
    missing = sorted(set(expected_paths) - set(actual_paths))
    if missing:
        _fail(f"protected source file missing: {missing[0]}.")
    unexpected = sorted(set(actual_paths) - set(expected_paths))
    if unexpected:
        _fail(f"unauthorized source file detected: {unexpected[0]}.")
    for relative in actual_paths:
        try:
            digest = _hash_file(base / relative)
        except OSError:
            _fail(f"protected source file unreadable: {relative}.")
        if not hmac.compare_digest(digest, files[relative]):
            _fail(f"source hash mismatch for {relative}.")
    return True


def _cli(argv: list[str]) -> int:
    if not argv or argv[0] != "--sign":
        sys.stderr.write("Usage: python -m app.integrity --sign\n")
        return 2
    try:
        manifest = generate_manifest()
    except (OSError, RuntimeError) as exc:
        _alert(f"could not sign integrity manifest: {exc}")
        return 1
    sys.stdout.write(f"Signed {MANIFEST_FILENAME} with {len(manifest['files'])} files.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv[1:]))
