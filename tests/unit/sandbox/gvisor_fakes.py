"""A gVisor member's measured files on a fake TD (``fakes.FakeTD`` and its subclasses).

``install_runtime`` writes the gVisor slots' seccomp profile and a measured runtime file whose
``seccomp_profile.sha256`` is that profile's and whose ``seccomp_oci_sha256`` is the canonical
sha256 of the ``linux.seccomp`` the fake podman writes into every OCI config (``fakes.OCI_SECCOMP``),
from the gVisor fixture document (``sandbox_gvisor_vectors.RUNTIME_DOCUMENT``), and returns the
checked ``GvisorRuntime``. Test-only material.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import oci_runtime

from .fakes import OCI_SECCOMP

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.append(str(FIXTURES))  # after the stdlib

GVISOR_PROFILE = {
    "defaultAction": "SCMP_ACT_ERRNO",
    "defaultErrnoRet": 38,
    "syscalls": [{"action": "SCMP_ACT_ALLOW", "names": ["read", "write"]}],
}


def runtime_document(profile_sha256: str, seccomp_oci_sha256: str) -> dict:
    import sandbox_gvisor_vectors as w3

    document = copy.deepcopy(w3.RUNTIME_DOCUMENT)
    document["seccomp_profile"]["sha256"] = profile_sha256
    document["seccomp_oci_sha256"] = seccomp_oci_sha256
    return document


def install_runtime(td) -> oci_runtime.GvisorRuntime:
    """Write the profile and the runtime file into ``td``'s tree; return the loaded runtime."""
    profile = (json.dumps(GVISOR_PROFILE, indent=2, sort_keys=True) + "\n").encode()
    td._write(td.paths.seccomp_gvisor, profile)
    raw = ss.canonical(
        runtime_document(ss.sha256_hex(profile), ss.canonical_sha256(OCI_SECCOMP))
    )
    td._write(td.paths.oci_runtime_gvisor, raw)
    # The helper directory holds the helper alone (bound at /.chutes-sandbox).
    td._write(td.paths.gvisor_helper_dir / "busybox", b"\x7fELF fake static busybox")
    oci_runtime.forget_loaded()
    return oci_runtime.load_runtime(td.paths.oci_runtime_gvisor)


def gvisor_claim(claim: dict) -> dict:
    """A claim for a gVisor member (``oci_runtime: "gvisor"``)."""
    return {**json.loads(json.dumps(claim)), "oci_runtime": "gvisor"}


def gvisor_payload(payload: dict) -> dict:
    """A shared start that names the gVisor runtime."""
    return {**json.loads(json.dumps(payload)), "oci_runtime": "gvisor"}
