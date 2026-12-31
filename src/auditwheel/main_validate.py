# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""Validate wheel ABI and exit with 1 if any problems found."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import argparse

from packaging.utils import InvalidWheelFilename

from auditwheel import options
from auditwheel.error import NonPlatformWheelError, WheelToolsError
from auditwheel.wheel_abi import analyze_wheel_abi
from auditwheel.wheeltools import get_wheel_architecture, get_wheel_libc

logger = logging.getLogger(__name__)


def configure_parser(sub_parsers: argparse._SubParsersAction[Any]) -> None:
    help_ = "Validate a wheel for external shared library dependencies."
    p = sub_parsers.add_parser("validate", help=help_, description=help_)
    p.add_argument("WHEEL_FILE", type=Path, help="Path to wheel file.")
    options.disable_isa_check(p)
    options.allow_pure_python_wheel(p)
    options.ldpaths(p)
    p.add_argument(
        "--json",
        dest="JSON",
        action="store_true",
        default=False,
        help="Output results in JSON format",
    )
    p.set_defaults(func=execute)


def execute(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    wheel_file: Path = args.WHEEL_FILE
    fn = wheel_file.name

    if not wheel_file.is_file():
        parser.error(f"cannot access {wheel_file}. No such file")

    try:
        arch = get_wheel_architecture(fn)
    except InvalidWheelFilename as e:
        parser.error(str(e))
    except (WheelToolsError, NonPlatformWheelError):
        logger.warning("The architecture could not be deduced from the wheel filename")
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
            args_ldpaths=args.LDPATHS,
        )
    except NonPlatformWheelError as e:
        logger.info("%s", e.message)
        if args.JSON:
            print(json.dumps({"version": 2, "wheel": fn, "error": e.message}))
        return 1

    policies = winfo.policies
    libs = winfo.external_refs[policies.highest.name].libs
    policy_upgrades: dict[str, Any] = {}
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

    if args.JSON:
        result = {
            "version": 2,
            "wheel": fn,
            "pure": False,
            "overall_tag": winfo.overall_policy.name,
            "sym_tag": winfo.sym_policy.name,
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
        # Exit 1 if any problems detected
        has_issues = (
            bool(policy_upgrades)
            or bool(winfo.versioned_symbols)
            or bool(libs)
            or bool(winfo.unknown_executable_stack)
            or bool(winfo.pyfpe_policy == policies.linux)
            or bool(winfo.ucs_policy == policies.linux)
            or bool(winfo.machine_policy == policies.linux)
        )
        print(json.dumps(result))
        return 1 if has_issues else 0

    # Non-JSON output - reuse show's display logic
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
            "This wheel uses the PyFPE_jbuf function, which is not compatible with the "
            " manylinux/musllinux tags. (see https://www.python.org/dev/peps/pep-0513/"
            "#fpectl-builds-vs-no-fpectl-builds)",
        )

    if winfo.ucs_policy == policies.linux:
        printp(
            "This wheel is compiled against a narrow unicode (UCS2) "
            "version of Python, which is not compatible with the "
            "manylinux/musllinux tags.",
        )

    if winfo.machine_policy == policies.linux:
        printp("This wheel depends on unsupported ISA extensions.")

    if winfo.executable_stack_policy == policies.linux:
        printp(
            "This wheel contains ELF files that require an executable stack or lack a "
            "required non-executable stack declaration.",
        )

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

    libs = winfo.external_refs[policies.lowest.name].libs
    if len(libs) == 0:
        printp("The wheel requires no external shared libraries! :)")
    else:
        printp("The following external shared libraries are required by the wheel:")
        print(
            json.dumps(
                {str(k): str(v) if v else None for k, v in sorted(libs.items())},
            ),
        )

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

    # Exit 1 if issues found, 0 if clean
    has_issues = (
        bool(policy_upgrades)
        or bool(winfo.versioned_symbols)
        or bool(libs)
        or bool(winfo.unknown_executable_stack)
        or bool(winfo.pyfpe_policy == policies.linux)
        or bool(winfo.ucs_policy == policies.linux)
        or bool(winfo.machine_policy == policies.linux)
    )
    return 1 if has_issues else 0


def printp(text: str) -> None:
    from textwrap import wrap

    print()
    print("\n".join(wrap(text, break_long_words=False, break_on_hyphens=False)))
