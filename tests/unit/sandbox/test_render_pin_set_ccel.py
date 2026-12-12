"""render_pin_set.py's TCG event-log parser: by default chutes-vm-images'
guest-tools/scripts/tdx-ccel.py of the checkout that holds this repository as
external/chutes-sandbox-runtime, or the one --ccel-parser names. It is found, loaded and checked
before any input is read: a parser that is not a file, does not load, or lacks the functions or
the constant render_pin_set uses is refused."""

from __future__ import annotations

import importlib.util
import os
import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
TOOL = REPO / "src" / "chutes-sandbox" / "tools" / "render_pin_set.py"
CACHE = "_render_pin_set_tdx_ccel"
STUB = (
    "PARSER = {name!r}\nTPM_ALG_SHA256 = 0x000B\n\n\n"
    "def parse_event_log(data):\n    return []\n\n\n"
    "def replay_sha256_pcrs(events):\n    return {{}}\n"
)


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _stub(path: Path, name: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(STUB.format(name=name), "utf-8")
    return path


def _main(tool, tmp_path: Path, parser: Path, pins: Path) -> int:
    return tool.main(
        [
            "--pins",
            str(pins),
            "--channel",
            "test",
            "--trust-set-fingerprint",
            "0" * 64,
            "--ccel-parser",
            str(parser),
            "--out",
            str(tmp_path / "pin-set.json"),
        ]
    )


@pytest.fixture
def fresh_parser():
    """No parser loaded before the test (the tool loads it once per process), and none left
    after it."""
    saved = sys.modules.pop(CACHE, None)
    yield
    sys.modules.pop(CACHE, None)
    if saved is not None:
        sys.modules[CACHE] = saved


def test_the_default_parser_is_the_parent_vm_images_checkouts(tmp_path, fresh_parser):
    """Run as the submodule external/chutes-sandbox-runtime, the tool finds the parser two
    directories above its repository's root."""
    vm_images = tmp_path / "chutes-vm-images"
    copy = vm_images / "external/chutes-sandbox-runtime/src/chutes-sandbox/tools/render_pin_set.py"
    copy.parent.mkdir(parents=True)
    shutil.copyfile(TOOL, copy)
    parser = _stub(vm_images / "guest-tools/scripts/tdx-ccel.py", "parent checkout")
    tool = _load(copy, "render_pin_set_as_submodule")
    assert tool.DEFAULT_CCEL_PARSER == parser
    assert tool.ccel_parser_path() == parser
    assert tool._tdx_ccel().PARSER == "parent checkout"


def test_an_explicit_parser_is_used(tmp_path, fresh_parser):
    tool = _load(TOOL, "render_pin_set_explicit")
    parser = _stub(tmp_path / "elsewhere/tdx-ccel.py", "explicit")
    assert tool.ccel_parser_path(parser) == parser
    code = _main(tool, tmp_path, parser, tmp_path / "absent-pins.yaml")
    # the parser is loaded and accepted at start; the run then stops at the absent trust file
    assert code == 2
    assert tool._ccel_parser == parser
    assert tool._tdx_ccel().PARSER == "explicit"


def test_a_missing_parser_is_refused(tmp_path, fresh_parser, capsys):
    tool = _load(TOOL, "render_pin_set_missing")
    missing = tmp_path / "no-such/tdx-ccel.py"
    with pytest.raises(tool.PinSetError, match="--ccel-parser"):
        tool.ccel_parser_path(missing)
    code = _main(tool, tmp_path, missing, tmp_path / "pins.yaml")
    assert code == 2
    error = capsys.readouterr().err
    assert error.startswith("refused: the TCG event-log parser ")
    assert str(missing) in error and "--ccel-parser" in error
    assert not (tmp_path / "pin-set.json").exists()


def test_without_a_parent_checkout_the_default_is_refused(tmp_path, fresh_parser):
    """A copy of the tool outside any chutes-vm-images checkout finds no parser and says how to
    name one."""
    copy = tmp_path / "chutes-sandbox-runtime/src/chutes-sandbox/tools/render_pin_set.py"
    copy.parent.mkdir(parents=True)
    shutil.copyfile(TOOL, copy)
    tool = _load(copy, "render_pin_set_standalone")
    assert not tool.DEFAULT_CCEL_PARSER.exists()
    with pytest.raises(tool.PinSetError, match="external/chutes-sandbox-runtime"):
        tool._tdx_ccel()


def _refused_before_any_input(tool, tmp_path, parser, capsys) -> str:
    """main() with a trust file that is not YAML: the parser's refusal comes first, so the trust
    file is never read."""
    pins = tmp_path / "pins.yaml"
    pins.write_bytes(b"\xff\xfe not a trust file")
    code = _main(tool, tmp_path, parser, pins)
    assert code == 2
    error = capsys.readouterr().err
    assert error.startswith("refused: the TCG event-log parser ")
    assert "--ccel-parser" in error and "trust file" not in error
    assert not (tmp_path / "pin-set.json").exists()
    assert CACHE not in sys.modules
    return error


def test_a_file_that_is_not_python_is_refused_before_any_input(tmp_path, fresh_parser, capsys):
    tool = _load(TOOL, "render_pin_set_not_python")
    parser = tmp_path / "tdx-ccel.py"
    parser.write_text("this is not ( Python\n", "utf-8")
    error = _refused_before_any_input(tool, tmp_path, parser, capsys)
    assert "does not load (SyntaxError)" in error


def test_a_parser_without_its_functions_is_refused_before_any_input(
    tmp_path, fresh_parser, capsys
):
    tool = _load(TOOL, "render_pin_set_no_functions")
    parser = tmp_path / "tdx-ccel.py"
    parser.write_text(
        "TPM_ALG_SHA256 = 0x000B\n\n\ndef parse_event_log(data):\n    return []\n", "utf-8"
    )
    error = _refused_before_any_input(tool, tmp_path, parser, capsys)
    assert "has no replay_sha256_pcrs" in error


def test_a_parser_without_its_constant_is_refused_before_any_input(tmp_path, fresh_parser, capsys):
    """A parser copy that lacks TPM_ALG_SHA256 is refused at start, not by a NameError later."""
    tool = _load(TOOL, "render_pin_set_no_constant")
    parser = tmp_path / "tdx-ccel.py"
    parser.write_text(
        "def parse_event_log(data):\n    return []\n\n\n"
        "def replay_sha256_pcrs(events):\n    return {}\n",
        "utf-8",
    )
    error = _refused_before_any_input(tool, tmp_path, parser, capsys)
    assert "has no TPM_ALG_SHA256" in error


@pytest.mark.skipif(
    os.geteuid() == 0,
    reason="root reads a file whatever its mode; the unreadable case needs a user",
)
def test_an_unreadable_parser_is_refused_before_any_input(tmp_path, fresh_parser, capsys):
    tool = _load(TOOL, "render_pin_set_unreadable")
    parser = _stub(tmp_path / "tdx-ccel.py", "unreadable")
    parser.chmod(0)
    try:
        error = _refused_before_any_input(tool, tmp_path, parser, capsys)
    finally:
        parser.chmod(0o600)
    assert "does not load (PermissionError)" in error
