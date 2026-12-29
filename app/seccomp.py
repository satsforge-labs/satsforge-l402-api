"""Validate the renderer and API seccomp profiles without third-party dependencies.

Run directly with ``python -m app.seccomp`` or ``python -m app.seccomp path/to/profile.json``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PROFILE = ROOT / "seccomp-chrome.json"
API_PROFILE = ROOT / "seccomp-api.json"

TIOCSTI = 0x5412
TIOCLINUX = 0x541C
CLONE_NEWUSER = 0x10000000
CLONE_NEWPID = 0x20000000
CLONE_NEWNET = 0x40000000
CLONE_NEWTIME = 0x80
# Namespace bits checked by clone/unshare rules: CLONE_NEWTIME (0x80) plus the
# legacy namespace mask 0x7E020000. The full mask must be present and exact.
NAMESPACE_MASK = 0x7E020080
ALLOWED_NAMESPACE_FLAGS = frozenset(
    {
        0,
        CLONE_NEWUSER,
        CLONE_NEWPID,
        CLONE_NEWNET,
        CLONE_NEWUSER | CLONE_NEWPID,
        CLONE_NEWUSER | CLONE_NEWNET,
        CLONE_NEWPID | CLONE_NEWNET,
        CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET,
    }
)
ALLOWED_SETNS_TYPES = frozenset({CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET})
ALLOWED_API_NAMESPACE_FLAGS = frozenset(
    {0, CLONE_NEWPID, CLONE_NEWNET, CLONE_NEWPID | CLONE_NEWNET}
)
ALLOWED_API_SETNS_TYPES = frozenset({CLONE_NEWPID, CLONE_NEWNET})

# prctl options the renderer may need. Anything outside this set fails validation.
PRCTL_ALLOWED_OPTIONS = frozenset(
    {1, 2, 3, 4, 7, 8, 15, 16, 21, 22, 23, 24, 27, 28, 29, 30, 38, 39, 40, 41, 42, 47}
)
PRCTL_REQUIRED_OPTIONS = frozenset({1, 4, 15, 22, 38, 39, 47})
PRCTL_FORBIDDEN_OPTIONS = frozenset({0, 35, 36, 37})
DANGEROUS_UNCONDITIONAL = frozenset(
    {
        "ptrace",
        "bpf",
        "mount",
        "umount2",
        "pivot_root",
        "reboot",
        "kexec_load",
        "kexec_file_load",
        "init_module",
        "finit_module",
        "delete_module",
        "process_vm_readv",
        "process_vm_writev",
        "userfaultfd",
        "perf_event_open",
        "keyctl",
        "add_key",
        "request_key",
        "open_by_handle_at",
        "setns",
    }
)


def validate_profile(profile: Any, *, api_profile: bool | None = None) -> list[str]:
    errors: list[str] = []
    if not isinstance(profile, dict):
        return ["profile must be a JSON object"]
    if api_profile is None:
        comment = str(profile.get("comment", "")).lower()
        api_profile = "api-side profile" in comment or "seccomp-api" in comment
    if profile.get("defaultAction") != "SCMP_ACT_ERRNO":
        errors.append("defaultAction must be SCMP_ACT_ERRNO")
    if int(profile.get("defaultErrnoRet", -1)) != 1:
        errors.append("defaultErrnoRet must be 1")
    architectures = profile.get("archMap")
    if not isinstance(architectures, list) or not architectures:
        errors.append("archMap must be a non-empty list")
    else:
        arch_names = {
            arch.get("architecture")
            for arch in architectures
            if isinstance(arch, dict)
        }
        if "SCMP_ARCH_X86_64" not in arch_names or "SCMP_ARCH_AARCH64" not in arch_names:
            errors.append("archMap must cover SCMP_ARCH_X86_64 and SCMP_ARCH_AARCH64")

    rules = profile.get("syscalls")
    if not isinstance(rules, list) or not rules:
        return errors + ["syscalls must be a non-empty list"]

    unconditional: set[str] = set()
    for rule in rules:
        if not isinstance(rule, dict):
            errors.append("syscall rule must be an object")
            continue
        names = rule.get("names")
        action = rule.get("action")
        args = rule.get("args")
        if not isinstance(names, list) or not names:
            errors.append("syscall rule needs a names list")
            continue
        if action == "SCMP_ACT_ALLOW" and not args:
            unconditional.update(str(name) for name in names)

    dangerous = sorted(unconditional & DANGEROUS_UNCONDITIONAL)
    if dangerous:
        errors.append(f"dangerous syscalls allowed unconditionally: {', '.join(dangerous)}")
    for required in ("chroot", "fork", "execve"):
        if required not in unconditional:
            errors.append(f"expected renderer syscall missing from unconditional allowlist: {required}")

    ioctl_allow_values: list[int] = []
    ioctl_deny_values: list[int] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        names = rule.get("names")
        if not isinstance(names, list) or names != ["ioctl"]:
            continue
        action = rule.get("action")
        args = rule.get("args")
        if action == "SCMP_ACT_ALLOW":
            if not args:
                errors.append("ioctl may not be allowed unconditionally")
                continue
            condition = args[0]
            if (
                not isinstance(condition, dict)
                or condition.get("index") != 1
                or condition.get("op") != "SCMP_CMP_EQ"
            ):
                errors.append("ioctl allow rule must constrain request code at argument index 1")
                continue
            ioctl_allow_values.append(int(condition.get("value", -1)))
        elif action == "SCMP_ACT_ERRNO":
            if rule.get("errnoRet") != 1:
                errors.append("ioctl deny rule must set errnoRet 1")
            if isinstance(args, list) and args:
                condition = args[0]
                if isinstance(condition, dict) and condition.get("index") == 1:
                    ioctl_deny_values.append(int(condition.get("value", -1)))
    if sorted(ioctl_deny_values) != [TIOCSTI, TIOCLINUX]:
        errors.append("ioctl deny rules must block TIOCSTI (0x5412) and TIOCLINUX (0x541C)")
    for blocked in (TIOCSTI, TIOCLINUX):
        if blocked in ioctl_allow_values:
            errors.append(f"blocked ioctl 0x{blocked:04X} appears in the allowlist")

    prctl_options: set[int] = set()
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        if rule.get("names") != ["prctl"] or rule.get("action") != "SCMP_ACT_ALLOW":
            continue
        args = rule.get("args")
        if not args:
            errors.append("prctl may not be allowed unconditionally")
            continue
        condition = args[0]
        if (
            not isinstance(condition, dict)
            or condition.get("index") != 0
            or condition.get("op") != "SCMP_CMP_EQ"
        ):
            errors.append("prctl allow rule must filter option at argument index 0")
            continue
        prctl_options.add(int(condition.get("value", -1)))
    if not prctl_options:
        errors.append("no filtered prctl allow rules found")
    extra = sorted(prctl_options - PRCTL_ALLOWED_OPTIONS)
    if extra:
        errors.append(f"prctl options outside allowlist: {extra}")
    missing = sorted(PRCTL_REQUIRED_OPTIONS - prctl_options)
    if missing:
        errors.append(f"required prctl options missing: {missing}")
    forbidden = sorted(prctl_options & PRCTL_FORBIDDEN_OPTIONS)
    if forbidden:
        errors.append(f"forbidden prctl options present: {forbidden}")

    namespace_flags: dict[str, set[int]] = {"clone": set(), "unshare": set()}
    setns_types: set[int] = set()
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        names = rule.get("names")
        if names not in (["clone"], ["unshare"], ["setns"]):
            continue
        name = names[0]
        action = rule.get("action")
        args = rule.get("args")
        if action != "SCMP_ACT_ALLOW":
            continue
        if not isinstance(args, list) or not args:
            errors.append(f"{name} may not be allowed unconditionally")
            continue
        condition = args[0]
        if not isinstance(condition, dict):
            errors.append(f"{name} rule has an invalid argument condition")
            continue
        if name in ("clone", "unshare"):
            if (
                condition.get("index") != 0
                or condition.get("op") != "SCMP_CMP_MASKED_EQ"
                or condition.get("value") != NAMESPACE_MASK
            ):
                errors.append(
                    f"{name} allow rule must use the exact namespace mask 0x{NAMESPACE_MASK:X}"
                )
                continue
            target = condition.get("valueTwo")
            if not isinstance(target, int) or target not in ALLOWED_NAMESPACE_FLAGS:
                errors.append(f"{name} allow rule uses an unexpected namespace flag set: {target}")
                continue
            namespace_flags[name].add(target)
        else:
            if condition.get("index") != 1 or condition.get("op") != "SCMP_CMP_EQ":
                errors.append("setns allow rule must match an exact nstype at argument index 1")
                continue
            nstype = condition.get("value")
            if not isinstance(nstype, int) or nstype not in ALLOWED_SETNS_TYPES:
                errors.append(f"setns allow rule uses a forbidden nstype: {nstype}")
                continue
            setns_types.add(nstype)
    if api_profile:
        if namespace_flags["unshare"]:
            errors.append("API profile may not allow unshare()")
        user_clone = sorted(
            flag for flag in namespace_flags["clone"] if flag & CLONE_NEWUSER
        )
        if user_clone:
            errors.append("API profile may not allow clone() with CLONE_NEWUSER")
        unexpected_clone = sorted(
            namespace_flags["clone"] - ALLOWED_API_NAMESPACE_FLAGS
        )
        if unexpected_clone:
            errors.append(f"API profile clone() rules exceed the allowed set: {unexpected_clone}")
        if not namespace_flags["clone"]:
            errors.append("API profile is missing the restricted clone() allow rules")
        if CLONE_NEWUSER in setns_types:
            errors.append("API profile may not allow setns(CLONE_NEWUSER)")
        unexpected_setns = sorted(setns_types - ALLOWED_API_SETNS_TYPES)
        if unexpected_setns:
            errors.append(f"API profile setns() rules exceed the allowed set: {unexpected_setns}")
    else:
        for name in ("clone", "unshare"):
            if namespace_flags[name] != set(ALLOWED_NAMESPACE_FLAGS):
                errors.append(
                    f"{name} allow rules must cover exactly the 8 allowed namespace flag combinations"
                )
        if setns_types != set(ALLOWED_SETNS_TYPES):
            errors.append(
                "setns allow rules must cover exactly CLONE_NEWUSER, CLONE_NEWPID and CLONE_NEWNET"
            )
    return errors


def load_profile(path: Path = DEFAULT_PROFILE) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate a seccomp profile JSON allowlist")
    parser.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    args = parser.parse_args(argv)
    try:
        errors = validate_profile(load_profile(args.profile))
    except (OSError, ValueError) as exc:
        print(f"seccomp profile error: {exc}", file=sys.stderr)
        return 1
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(f"OK: {args.profile.name} passed allowlist validation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
