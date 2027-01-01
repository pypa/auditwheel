from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

from packaging.utils import InvalidWheelFilename

from auditwheel import options

if TYPE_CHECKING:
    import argparse

    from auditwheel.wheel_abi import WheelAbIInfo

logger = logging.getLogger(__name__)


def configure_parser(sub_parsers: Any) -> None:  # noqa: ANN401
    help_ = "Audit a wheel for external shared library dependencies."
    p = sub_parsers.add_parser("show", help=help_, description=help_)
    p.add_argument("WHEEL_FILE", type=Path, help="Path to wheel file.")
    p.add_argument(
        "--json",
        dest="JSON",
        action="store_true",
        default=False,
        help="Output results in JSON format",
    )
    options.disable_isa_check(p)
    options.allow_pure_python_wheel(p)
    options.ldpaths(p)
    p.add_argument(
        "--hardening",
        dest="HARDENING",
        action="store_true",
        default=False,
        help="Show RELRO, immediate binding, and x86 hardening properties for each ELF file",
    )
    p.set_defaults(func=execute)


def printp(text: str) -> None:
    from textwrap import wrap

    print()
    print("\n".join(wrap(text, break_long_words=False, break_on_hyphens=False)))


def _output_json(fn: str, winfo: WheelAbIInfo) -> None:
    from auditwheel import json

    policies = winfo.policies
    libs = winfo.external_refs[policies.highest.name].libs

    policy_upgrades: dict[str, dict[str, Any]] = {}
    for p in policies:
        if p > winfo.overall_policy:
            entry: dict[str, Any] = {}
            p_libs = winfo.external_refs[p.name].libs
            if len(p_libs):
                entry["libs_to_eliminate"] = sorted(p_libs.keys())
            blacklist = winfo.external_refs[p.name].blacklist
            if len(blacklist):
                entry["blacklisted_symbols"] = {k: sorted(v) for k, v in sorted(blacklist.items())}
            if entry:
                policy_upgrades[p.name] = entry

    result: dict[str, Any] = {
        "version": 2,
        "wheel": fn,
        "pure": False,
        "overall_tag": winfo.overall_policy.name,
        "sym_tag": winfo.sym_policy.name,
        "pyfpe": winfo.pyfpe_policy == policies.linux,
        "ucs2": winfo.ucs_policy == policies.linux,
        "unsupported_isa": winfo.machine_policy == policies.linux,
        "executable_stack": (
            True
            if winfo.executable_stack_policy == policies.linux
            else None
            if winfo.unknown_executable_stack
            else False
        ),
        "versioned_symbols": {k: sorted(v) for k, v in sorted(winfo.versioned_symbols.items())},
        "external_libs": {str(k): str(v) if v else None for k, v in sorted(libs.items())},
        "policy_upgrades": policy_upgrades,
    }

    print(json.dumps(result))


def _hardening_status(*, value: bool | None) -> str:
    if value is None:
        return "unknown"
    return "present" if value else "absent"


def _file_count(count: int) -> str:
    return f"{count} file" if count == 1 else f"{count} files"


def _output_hardening_summary(winfo: WheelAbIInfo) -> None:
    counts = {name: [0, 0] for name in ("RELRO", "NOW", "SHSTK", "IBT")}
    for info in winfo.hardening.values():
        properties = (
            ("RELRO", info.relro),
            ("NOW", info.immediate_binding),
            ("SHSTK", info.shadow_stack if info.supports_x86_properties else None),
            ("IBT", info.indirect_branch_tracking if info.supports_x86_properties else None),
        )
        for name, value in properties:
            if value is True:
                counts[name][0] += 1
            elif value is False:
                counts[name][1] += 1
    lines = []
    for name, (present, missing) in counts.items():
        if present and missing:
            lines.append(
                f"  {name}: present in {_file_count(present)}, missing in {_file_count(missing)}.",
            )
    if not lines:
        return

    print()
    print("This wheel contains ELF files with inconsistent hardening properties:")
    print("\n".join(lines))
    print()
    print("Run auditwheel show --hardening for per-file details.")


def _output_hardening(winfo: WheelAbIInfo) -> None:
    rows = []
    for member, info in winfo.hardening.items():
        values = (
            _hardening_status(value=info.relro),
            _hardening_status(value=info.immediate_binding),
            _hardening_status(value=info.shadow_stack) if info.supports_x86_properties else "N/A",
            (
                _hardening_status(value=info.indirect_branch_tracking)
                if info.supports_x86_properties
                else "N/A"
            ),
        )
        rows.append((member.name, *values))

    columns = ("ELF file", "RELRO", "NOW", "SHSTK", "IBT")
    widths = [max(len(column), *(len(row[i]) for row in rows)) for i, column in enumerate(columns)]
    print()
    for row in (columns, *rows):
        print(
            "  ".join(
                value.ljust(width) for value, width in zip(row, widths, strict=True)
            ).rstrip(),
        )


def execute(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    from auditwheel import json
    from auditwheel.error import NonPlatformWheelError, WheelToolsError
    from auditwheel.wheel_abi import analyze_wheel_abi
    from auditwheel.wheeltools import get_wheel_architecture, get_wheel_libc

    if args.HARDENING and args.JSON:
        parser.error("--hardening cannot be combined with --json")

    wheel_file: Path = args.WHEEL_FILE
    fn = wheel_file.name

    if not wheel_file.is_file():
        parser.error(f"cannot access {wheel_file}. No such file")

    fn = wheel_file.name
    is_pure_python = False
    try:
        arch = get_wheel_architecture(fn)
    except InvalidWheelFilename as e:
        parser.error(str(e))
    except (WheelToolsError, NonPlatformWheelError) as e:
        logger.warning("The architecture could not be deduced from the wheel filename")
        is_pure_python = isinstance(e, NonPlatformWheelError)
        arch = None

    try:
        libc = get_wheel_libc(fn)
    except WheelToolsError:
        logger.debug("The libc could not be deduced from the wheel filename")
        libc = None

    try:
        winfo = analyze_wheel_abi(
            libc,
            arch,
            wheel_file,
            frozenset(),
            disable_isa_ext_check=args.DISABLE_ISA_EXT_CHECK,
            allow_graft=False,
            # The text output reports inconsistent hardening properties by
            # default; JSON output and its schema are unchanged.
            collect_hardening=not args.JSON,
            args_ldpaths=args.LDPATHS,
        )
    except NonPlatformWheelError as e:
        logger.info("%s", e.message)
        if is_pure_python and args.ALLOW_PURE_PY_WHEEL:
            if args.JSON:
                print(json.dumps({"version": 2, "wheel": fn, "pure": True}))
            return 0
        if args.JSON:
            print(json.dumps({"version": 2, "wheel": fn, "error": e.message}))
        return 1

    if args.JSON:
        _output_json(fn, winfo)
        return 0

    policies = winfo.policies

    _output_hardening_summary(winfo)
    if args.HARDENING:
        _output_hardening(winfo)

    libs_with_versions = [f"{k} with versions {v}" for k, v in winfo.versioned_symbols.items()]

    printp(
        f'{fn} is consistent with the following platform tag: "{winfo.overall_policy.name}".',
    )

    if winfo.unknown_executable_stack:
        printp(
            "This wheel contains ELF files without PT_GNU_STACK. Stack executability is "
            "unknown from these headers alone; target libc and architecture stack "
            "policy determines compatibility.",
        )

    if winfo.pyfpe_policy == policies.linux:
        printp(
            "This wheel uses the PyFPE_jbuf function, which is not compatible with the"
            " manylinux/musllinux tags. (see https://www.python.org/dev/peps/pep-0513/"
            "#fpectl-builds-vs-no-fpectl-builds)",
        )
        if args.verbose < 1:
            return 0

    if winfo.ucs_policy == policies.linux:
        printp(
            "This wheel is compiled against a narrow unicode (UCS2) "
            "version of Python, which is not compatible with the "
            "manylinux/musllinux tags.",
        )
        if args.verbose < 1:
            return 0

    if winfo.machine_policy == policies.linux:
        printp("This wheel depends on unsupported ISA extensions.")
        if args.verbose < 1:
            return 0

    if winfo.executable_stack_policy == policies.linux:
        printp(
            "This wheel contains ELF files that require an executable stack or lack a "
            "required non-executable stack declaration.",
        )
        if args.verbose < 1:
            return 0

    if len(libs_with_versions) == 0:
        printp(
            "The wheel references no external versioned symbols from "
            "system-provided shared libraries.",
        )
    else:
        printp(
            "The wheel references external versioned symbols in these "
            f"system-provided shared libraries: {', '.join(libs_with_versions)}",
        )

    if winfo.sym_policy < policies.highest:
        printp(
            f'This constrains the platform tag to "{winfo.sym_policy.name}". '
            "In order to achieve a more compatible tag, you would "
            "need to recompile a new wheel from source on a system "
            "with earlier versions of these libraries, such as "
            "a recent manylinux image.",
        )
        if args.verbose < 1:
            return 0

    libs = winfo.external_refs[policies.lowest.name].libs
    if len(libs) == 0:
        printp("The wheel requires no external shared libraries! :)")
    else:
        printp("The following external shared libraries are required by the wheel:")
        print(json.dumps(dict(sorted(libs.items()))))

    for p in policies:
        if p > winfo.overall_policy:
            libs = winfo.external_refs[p.name].libs
            if len(libs):
                printp(
                    f"In order to achieve the tag platform tag {p.name!r} "
                    "the following shared library dependencies "
                    "will need to be eliminated:",
                )
                printp(", ".join(sorted(libs.keys())))
            blacklist = winfo.external_refs[p.name].blacklist
            if len(blacklist):
                printp(
                    f"In order to achieve the tag platform tag {p.name!r} "
                    "the following black-listed symbol dependencies "
                    "will need to be eliminated:",
                )
                for key in sorted(blacklist.keys()):
                    printp(f"From {key}: " + ", ".join(sorted(blacklist[key])))
    return 0
