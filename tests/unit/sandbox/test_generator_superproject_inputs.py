"""The fixture generator's pin set v2 inputs (gcp_predicted_provenance_{tdx,snp}_v1.json and
gcp_vtpm_logs/) are chutes-vm-images fixtures: read from the checkout that holds this repository as
external/chutes-sandbox-runtime, and refused when absent. Its outputs stay beside it."""

from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
GENERATOR = REPO / "tests" / "fixtures" / "generate_sandbox_fixtures.py"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _copy(root: Path, name: str):
    copy = root / "tests" / "fixtures" / "generate_sandbox_fixtures.py"
    copy.parent.mkdir(parents=True)
    shutil.copyfile(GENERATOR, copy)
    return _load(copy, name)


def _provenance(vcpus):
    return {
        "tee_type": "tdx",
        "measurements": [{"vcpus": count, "values": {"row": count}} for count in vcpus],
        "required_vcpu_sizes": list(vcpus),
    }


def test_the_inputs_are_read_from_the_superproject(tmp_path):
    vm_images = tmp_path / "chutes-vm-images"
    generator = _copy(vm_images / "external" / "chutes-sandbox-runtime", "generator_as_submodule")
    fixtures = vm_images / "tests" / "fixtures"
    assert generator.SUPERPROJECT_FIXTURES == fixtures
    assert generator.PIN_SET_V2_VTPM_LOG == fixtures / "gcp_vtpm_logs" / "gcpred-snp-dbg-sbon"
    assert generator.HERE == vm_images / "external/chutes-sandbox-runtime/tests/fixtures"
    fixtures.mkdir(parents=True)
    (fixtures / "gcp_predicted_provenance_tdx_v1.json").write_text(
        json.dumps(_provenance([4, 8])), "utf-8"
    )
    document = generator._sandbox_provenance("tdx")
    assert document["measurements"] == [{"vcpus": 4, "values": {"row": 4}}]
    assert document["required_vcpu_sizes"] == [4]


def test_an_absent_input_is_refused(tmp_path):
    """Outside a chutes-vm-images checkout (no tests/fixtures two directories above the
    repository's root) the inputs are refused with what to do."""
    generator = _copy(tmp_path / "a" / "b" / "chutes-sandbox-runtime", "generator_standalone")
    assert not generator.SUPERPROJECT_FIXTURES.exists()
    with pytest.raises(FileNotFoundError, match="external/chutes-sandbox-runtime") as refused:
        generator._sandbox_provenance("tdx")
    assert "gcp_predicted_provenance_tdx_v1.json" in str(refused.value)
    with pytest.raises(FileNotFoundError, match="chutes-vm-images fixtures"):
        generator.superproject_input(generator.PIN_SET_V2_VTPM_LOG / "tpmlog.bin")
