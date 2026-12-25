from __future__ import annotations

from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch
from zipfile import ZipFile

import pytest
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import NoteSection

from auditwheel.elfutils import (
    ElfHardening,
    elf_file_filter,
    elf_find_ucs2_symbols,
    elf_find_versioned_symbols,
    elf_hardening,
    elf_read_dt_needed,
    elf_references_pyfpe_jbuf,
    get_undefined_symbols,
    wheel_hardening,
)
from auditwheel.lddtree import elf_has_executable_stack


@pytest.mark.parametrize(
    ("segments", "expected"),
    [
        ([], None),
        ([{"p_type": "PT_LOAD", "p_flags": 7}], None),
        ([{"p_type": "PT_GNU_STACK", "p_flags": 6}], False),
        ([{"p_type": "PT_GNU_STACK", "p_flags": 7}], True),
    ],
)
def test_elf_has_executable_stack(segments, expected):
    elf = Mock()
    elf.iter_segments.return_value = [Mock(header=Mock(**segment)) for segment in segments]
    assert elf_has_executable_stack(elf) is expected


@pytest.mark.parametrize("architecture", ["x86_64", "i686", "aarch64", "s390x"])
@pytest.mark.parametrize("stack_flags", [None, 6, 7], ids=["absent", "rw", "rwx"])
def test_elf_has_executable_stack_real_elf(architecture, stack_flags):
    wheel = (
        Path(__file__).parents[1]
        / "bundled-wheels"
        / "glibc"
        / f"testsimple-0.0.1-cp313-cp313-linux_{architecture}.whl"
    )
    with ZipFile(wheel) as archive:
        name = next(name for name in archive.namelist() if name.endswith(".so"))
        data = bytearray(archive.read(name))

    elf = ELFFile(BytesIO(data))
    stack_headers = 0
    for index, segment in enumerate(elf.iter_segments()):
        if segment.header.p_type != "PT_GNU_STACK":
            continue
        stack_headers += 1
        header = segment.header
        if stack_flags is None:
            header.p_type = "PT_NULL"
        else:
            header.p_flags = stack_flags
        offset = elf.header.e_phoff + index * elf.header.e_phentsize
        data[offset : offset + elf.header.e_phentsize] = elf.structs.Elf_Phdr.build(header)
    assert stack_headers == 1

    modified_elf = ELFFile(BytesIO(data))
    expected = None if stack_flags is None else bool(stack_flags & 1)
    assert elf_has_executable_stack(modified_elf) is expected


def test_elf_hardening():
    elf = Mock()
    elf.header = {"e_machine": "EM_X86_64"}
    elf.iter_segments.return_value = [Mock(header=Mock(p_type="PT_GNU_RELRO"))]
    tag = Mock()
    tag.entry.d_tag = "DT_FLAGS_1"
    tag.entry.d_val = 1
    tag.d_flags = 1
    elf.get_section_by_name.return_value.iter_tags.return_value = [tag]
    prop = Mock(pr_type="GNU_PROPERTY_X86_FEATURE_1_AND", pr_datasz=4, pr_data=3)
    note = Mock(spec=NoteSection)
    note.iter_notes.return_value = [
        {"n_type": "NT_GNU_PROPERTY_TYPE_0", "n_name": "GNU", "n_desc": [prop]},
    ]
    elf.iter_sections.return_value = [note]

    assert elf_hardening(elf) == ElfHardening(True, True, True, True, True)


@pytest.mark.parametrize(
    ("features", "shadow_stack", "ibt"),
    [(0, False, False), (1, False, True), (2, True, False), (3, True, True), (None, None, None)],
)
def test_elf_hardening_x86_properties(features, shadow_stack, ibt):
    elf = Mock()
    elf.header = {"e_machine": "EM_X86_64"}
    elf.iter_segments.return_value = []
    elf.get_section_by_name.return_value = None
    with patch("auditwheel.elfutils._x86_feature_flags", return_value=features):
        result = elf_hardening(elf)

    assert result.relro is False
    assert result.immediate_binding is False
    assert result.shadow_stack is shadow_stack
    assert result.indirect_branch_tracking is ibt
    assert result.supports_x86_properties is True


def test_elf_hardening_marks_non_x86_properties_not_applicable():
    elf = Mock()
    elf.header = {"e_machine": "EM_AARCH64"}
    elf.iter_segments.return_value = []
    elf.get_section_by_name.return_value = None
    with patch("auditwheel.elfutils._x86_feature_flags") as feature_loader:
        result = elf_hardening(elf)

    feature_loader.assert_not_called()
    assert result.supports_x86_properties is False
    assert result.shadow_stack is None
    assert result.indirect_branch_tracking is None


@pytest.mark.parametrize("missing_member", [False, True])
def test_wheel_hardening_uses_record_members(tmp_path, missing_member):
    member = "missing.so" if missing_member else "extension.so"
    wheel = tmp_path / "example-1.0-py3-none-any.whl"
    with ZipFile(wheel, "w") as archive:
        archive.writestr(
            "example-1.0.dist-info/RECORD",
            f"{member},sha256=,0\nnotes.txt,sha256=,0\n",
        )
        archive.writestr("notes.txt", "not an ELF file")
        if not missing_member:
            archive.write("tests/integration/libffi.so.5", "extension.so")

    result = wheel_hardening(wheel)

    assert [name for name, _ in result] == [member]
    if missing_member:
        assert result[0][1] is None
    else:
        info = result[0][1]
        assert info is not None
        assert isinstance(info.relro, bool)
        assert isinstance(info.immediate_binding, bool)


def test_elf_hardening_absent_dynamic_tags():
    elf = Mock()
    elf.header = {"e_machine": "EM_X86_64"}
    elf.iter_segments.return_value = []
    elf.get_section_by_name.return_value = None
    with patch("auditwheel.elfutils._x86_feature_flags", return_value=0):
        assert elf_hardening(elf).immediate_binding is False


@pytest.mark.parametrize(
    ("tag_name", "flags", "expected"),
    [
        ("DT_BIND_NOW", 0, True),
        ("DT_FLAGS", 8, True),
        ("DT_FLAGS_1", 1, True),
        ("DT_NEEDED", 0, False),
    ],
)
def test_elf_hardening_dynamic_tags(tag_name, flags, expected):
    elf = Mock()
    elf.header = {"e_machine": "EM_X86_64"}
    elf.iter_segments.return_value = []
    tag = Mock()
    tag.entry.d_tag = tag_name
    tag.entry.d_val = flags
    tag.d_flags = flags
    elf.get_section_by_name.return_value.iter_tags.return_value = [tag]
    with patch("auditwheel.elfutils._x86_feature_flags", return_value=0):
        assert elf_hardening(elf).immediate_binding is expected


class MockSymbol(dict[str, Any]):
    """Mock representing a Symbol in ELFTools."""

    def __init__(self, name: str, **kwargs):  # type: ignore[no-untyped-def]
        super().__init__(**kwargs)
        self._name = name

    @property
    def name(self):
        return self._name


@patch("auditwheel.elfutils.ELFFile")
class TestElfReadDt:
    def test_missing_section(self, elffile_mock, tmp_path):
        fake = tmp_path / "fake.so"

        # GIVEN
        fake.touch()
        elffile_mock.return_value.get_section_by_name.return_value = None

        # THEN
        with pytest.raises(ValueError, match=r"^Could not find \.dynamic section.*"):
            # WHEN
            elf_read_dt_needed(fake)

    def test_needed_libs(self, elffile_mock, tmp_path):
        fake = tmp_path / "fake.so"

        # GIVEN
        fake.touch()
        section_mock = Mock()
        tag1 = Mock(needed="libz.so")
        tag1.entry.d_tag = "DT_NEEDED"
        tag2 = Mock(needed="libfoo.so")
        tag2.entry.d_tag = "DT_NEEDED"
        section_mock.iter_tags.return_value = [tag1, tag2]
        elffile_mock.return_value.get_section_by_name.return_value = section_mock

        # WHEN
        needed = elf_read_dt_needed(fake)

        # THEN
        assert len(needed) == 2
        assert "libz.so" in needed
        assert "libfoo.so" in needed


@patch("auditwheel.elfutils.ELFFile")
class TestElfFileFilter:
    def test_filter(self, elffile_mock, tmp_path):  # noqa: ARG002
        file1 = tmp_path / "file1.so"
        file2 = tmp_path / "file2.so"
        file1.touch()
        file2.touch()
        result = elf_file_filter([file1, file2])
        assert len(list(result)) == 2

    def test_some_py_files(self, elffile_mock, tmp_path):  # noqa: ARG002
        file1 = tmp_path / "file1.py"
        file2 = tmp_path / "file2.so"
        file3 = tmp_path / "file3.py"
        file1.touch()
        file2.touch()
        file3.touch()
        result = elf_file_filter([file1, file2, file3])
        assert len(list(result)) == 1

    def test_not_elf(self, elffile_mock, tmp_path):
        file1 = tmp_path / "file1.notelf"
        file2 = tmp_path / "file2.notelf"

        # GIVEN
        file1.touch()
        file2.touch()
        elffile_mock.side_effect = ELFError

        # WHEN
        result = elf_file_filter([file1, file2])

        # THEN
        assert len(list(result)) == 0


class TestElfFindVersionedSymbols:
    def test_find_symbols(self):
        # GIVEN
        elf = Mock()
        verneed = Mock()
        verneed.configure_mock(name="foo-lib")
        veraux = Mock()
        veraux.configure_mock(name="foo-lib")
        elf.get_section_by_name.return_value.iter_versions.return_value = ((verneed, [veraux]),)

        # WHEN
        symbols = list(elf_find_versioned_symbols(elf))

        # THEN
        assert symbols == [("foo-lib", "foo-lib")]

    @pytest.mark.parametrize("ld_name", ["ld-linux", "ld64.so.2", "ld64.so.1"])
    def test_only_ld_linux(self, ld_name):
        # GIVEN
        elf = Mock()
        verneed = Mock()
        verneed.configure_mock(name=ld_name)
        veraux = Mock()
        veraux.configure_mock(name="foo-lib")
        elf.get_section_by_name.return_value.iter_versions.return_value = ((verneed, [veraux]),)

        # WHEN
        symbols = list(elf_find_versioned_symbols(elf))

        # THEN
        assert len(symbols) == 0

    def test_empty_section(self):
        # GIVEN
        elf = Mock()
        elf.get_section_by_name.return_value = None

        # WHEN
        symbols = list(elf_find_versioned_symbols(elf))

        # THEN
        assert len(symbols) == 0


class TestFindUcs2Symbols:
    def test_missing_dynsym_section(self):
        # GIVEN
        elf = Mock()
        elf.get_section_by_name.return_value = None

        # THEN
        result = list(elf_find_ucs2_symbols(elf))
        assert result == []

    def test_elf_find_ucs2_symbols(self):
        # GIVEN
        elf = Mock()

        asunicode = MockSymbol(
            "PyUnicodeUCS2_AsUnicode",
            st_shndx="SHN_UNDEF",
            st_info={"type": "STT_FUNC"},
        )
        elf_symbols = (asunicode, Mock())
        elf_symbols[1].name = "foobar"
        elf.get_section_by_name.return_value.iter_symbols.return_value = elf_symbols

        # WHEN
        symbols = list(elf_find_ucs2_symbols(elf))

        # THEN
        assert len(symbols) == 1
        assert symbols[0] == "PyUnicodeUCS2_AsUnicode"

    def test_elf_find_ucs2_symbols_no_symbol(self):
        # GIVEN
        elf = Mock()

        elf_symbols = (MockSymbol("FooSymbol"),)
        elf.get_section_by_name.return_value.iter_symbols.return_value = elf_symbols

        # WHEN/THEN
        symbols = list(elf_find_ucs2_symbols(elf))
        assert len(symbols) == 0


class TestElfReferencesPyPFE:
    def test_elf_references_pyfpe_jbuf(self):
        # GIVEN
        elf = Mock()
        symbols = (
            MockSymbol(
                "PyFPE_jbuf",
                st_shndx="SHN_UNDEF",
                st_info={"type": "STT_FUNC"},
            ),
        )

        elf.get_section_by_name.return_value.iter_symbols.return_value = symbols

        # WHEN/THEN
        assert elf_references_pyfpe_jbuf(elf) is True

    def test_elf_references_pyfpe_jbuf_false(self):
        # GIVEN
        elf = Mock()
        symbols = (
            MockSymbol(
                "SomeSymbol",
                st_shndx="SHN_UNDEF",
                st_info={"type": "STT_FUNC"},
            ),
        )

        elf.get_section_by_name.return_value.iter_symbols.return_value = symbols

        # WHEN/THEN
        assert elf_references_pyfpe_jbuf(elf) is False

    def test_elf_references_pyfpe_jbuf_no_section(self):
        # GIVEN
        elf = Mock()

        # WHEN
        elf.get_section_by_name.return_value = None

        # WHEN/THEN
        assert elf_references_pyfpe_jbuf(elf) is False


@patch("auditwheel.elfutils.ELFFile")
class TestGetUndefinedSymbols:
    def test_missing_dynsym_section(self, elffile_mock, tmp_path):
        fake = tmp_path / "fake.so"

        # GIVEN
        fake.touch()
        elffile_mock.return_value.get_section_by_name.return_value = None

        # THEN
        result = get_undefined_symbols(fake)
        assert result == set()
