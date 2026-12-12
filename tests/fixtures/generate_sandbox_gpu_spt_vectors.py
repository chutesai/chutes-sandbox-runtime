"""Writes ``sandbox_gpu_spt_v1.json``: the shared module's I7 vectors for the one-GPU Blackwell form
(a chute instance that runs as a pod on 1 of its 8-GPU TDX VM's GPUs, the GPU signing single-GPU
passthrough mode SPT), one per model::

    python tests/fixtures/generate_sandbox_gpu_spt_vectors.py [--check]

``--check`` regenerates the vectors and fails if the committed file differs.

Every byte is synthetic and made here from fixed labels with ``tests/unit/sandbox/e2ee_material.py``
(its test NRAS PKI, keys and quote-shaped TDX quotes) and the GPU material below (a test device
certificate chain and an SPDM measurements report). No Chutes instance, NVIDIA or Intel material is
in them: the NRAS answers and key set come from the test PKI, whose intermediate tests pin in place
of NVIDIA's anchors (``e2ee_material.pinned_test_anchor``).

The generator first writes, in a temporary directory, the inputs a capture gives it, then reads them
as JSON data only:

- for each ``nras`` model, an E2EE gateway record (``<dir>/rec/chutes-model-attestation.jsonl``
  and ``<dir>/rec/bodies/<sha256>``): the models lookup, the measurement list, the chute's evidence
  (its outcome carrying one verdict per instance checked), the instance listing, Intel's collateral,
  NVIDIA's answer on each instance's GPU and NVIDIA's key set;
- a scan directory: the measurement list (``measurements.json``), the model list (``models.json``)
  and, for each ``gpu_report`` model, the chute's evidence (``evidence-<model>.json``).

Two kinds of vector:

- ``nras``: the first instance the gateway checked, with the gateway's ``gpu_verdict`` and
  ``gpu_keys`` call data (the hosted runner's record form), NVIDIA's answer's exact bytes and the
  keys of the recorded key set the answer's tokens name. J13's I7 reads them as it reads a run's
  records.
- ``gpu_report``: the first instance of a chute's evidence (no NVIDIA answer asked): its quote and
  GPU evidence.

Each vector keeps the quote and the GPU evidence exactly as the evidence served them, the first row
of the measurement list the quote matches (its MRTD and runtime RTMR0-3), and its sources by
sha256.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
OUT = HERE / "sandbox_gpu_spt_v1.json"
MATERIAL = REPO / "tests" / "unit" / "sandbox" / "e2ee_material.py"

SCHEMA = "chutes.sandbox-gpu-spt-vectors.v1"
RECORD_FILE = "rec/chutes-model-attestation.jsonl"
MEASUREMENTS = "measurements.json"
MODELS = "models.json"
# The models: (model, instances of its chute) for the three gateway records, then the four the
# scan read. Every instance runs on one Blackwell GPU signing SPT.
NRAS = (
    ("example/one-gpu-model-a-TEE", 2),
    ("example/one-gpu-model-b-TEE", 1),
    ("example/one-gpu-model-c-TEE", 2),
)
SCAN = (
    ("example/one-gpu-model-d-TEE", 3),
    ("example/one-gpu-model-e-TEE", 1),
    ("example/one-gpu-model-f-TEE", 2),
    ("example/one-gpu-model-g-TEE", 1),
)
# The measurement list: (label, name, GPU count, GPU type). Instances run on the three 8-GPU RTX PRO
# 6000 rows; the others are rows they must not match.
ROWS = (
    ("spt/row-h200", "8xh200 [test]", 8, "h200"),
    ("spt/row-pro6000-a", "8xpro_6000 [test, numa-a]", 8, "pro_6000"),
    ("spt/row-b300", "8xb300 [test]", 8, "b300"),
    ("spt/row-pro6000-b", "8xpro_6000 [test, flat-b]", 8, "pro_6000"),
    ("spt/row-pro6000-1", "1xpro_6000 [test]", 1, "pro_6000"),
    ("spt/row-pro6000-c", "8xpro_6000 [test, numa-c]", 8, "pro_6000"),
)
INSTANCE_ROWS = ("spt/row-pro6000-a", "spt/row-pro6000-b", "spt/row-pro6000-c")
# NVIDIA's key set: two signing keys under the test intermediate (the first record's tokens name
# the first, the others the second), a retired key, and the intermediate alone.
SIGNING_KIDS = ("nv-eat-kid-test-0001", "nv-eat-kid-test-0002")
RETIRED_KID = "nv-eat-kid-test-0000"
CHIP = "GB202"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha(value) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha(text.encode("utf-8"))


def material():
    """``tests/unit/sandbox/e2ee_material.py``, loaded by path."""
    name = "e2ee_material"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, MATERIAL)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


# --- the synthetic GPU: a device certificate chain and an SPDM measurements report ---------------


def _name(common_name: str, serial: str | None = None):
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    if serial is not None:
        attributes.append(x509.NameAttribute(NameOID.SERIAL_NUMBER, serial))
    return x509.Name(attributes)


def _gpu_certificate(
    subject, key, issuer, issuer_key, serial: int, *, ca: bool, fwid: bool
):
    from datetime import datetime, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2036, 1, 1, tzinfo=timezone.utc))
    )
    if ca:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
    if fwid:
        # The per-firmware leaf carries a TCG DICE FWID extension (its content is not read).
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier("2.23.133.5.4.1.1"), b"\x30\x00"
            ),
            critical=False,
        )
    return builder.sign(issuer_key, hashes.SHA384(), ecdsa_deterministic=True)


def gpu_chain(label: str) -> bytes:
    """A GPU's PEM certificate chain as the evidence serves it: the per-firmware leaf (a DICE
    FWID), the GPU's identity certificate (a hexadecimal subject serial number, no FWID) and a test
    device CA."""
    from cryptography.hazmat.primitives import serialization

    m = material()
    ca_key = m.p384("spt/gpu-device-ca")
    ca_name = _name("Test GPU Device Identity CA")
    ca = _gpu_certificate(ca_name, ca_key, ca_name, ca_key, 1, ca=True, fwid=False)
    digest = hashlib.sha256(f"{label}/device".encode()).digest()
    device_key = m.p384(f"{label}/device")
    device_name = _name(f"Test {CHIP} BROM", serial=digest[:9].hex().upper())
    device = _gpu_certificate(
        device_name, device_key, ca_name, ca_key, 2, ca=True, fwid=False
    )
    leaf_key = m.p384(f"{label}/leaf")
    leaf = _gpu_certificate(
        _name(f"Test {CHIP} FMC LF", serial=digest[9:25].hex().upper()),
        leaf_key,
        device_name,
        device_key,
        int.from_bytes(digest[:19], "big") | 1,
        ca=False,
        fwid=True,
    )
    return b"".join(
        c.public_bytes(serialization.Encoding.PEM) for c in (leaf, device, ca)
    )


# The layout of a GB202 report signing SPT: (opaque-data type, size) in the order the GPU signs
# them, and the number of measurement blocks. Types 21 (PROTECTED_PCIE_STATUS) and 22 (SWITCH_PDI)
# are absent; type 11 holds 0xaa, which is not the Protected-PCIe status.
SPT_OPAQUE = (
    (6, 8),
    (14, 4),
    (15, 9),
    (16, 5),
    (17, 5),
    (18, 5),
    (19, 2),
    (3, 10),
    (4, 8),
    (12, 256),
    (13, 4),
    (11, 1),
    (20, 48),
    (33, 2),
    (35, 6),
    (34, 2),
    (36, 2),
)
SPT_BLOCKS = 64
SPT_VALUES = {
    11: b"\xaa",
    35: CHIP.encode() + b"\x00",
    34: struct.pack("<H", 1),
    36: struct.pack("<H", 0),
}


def _filler(text: str, size: int) -> bytes:
    out = b""
    while len(out) < size:
        out += hashlib.sha256(f"{text}/{len(out)}".encode()).digest()
    return out[:size]


def spt_report(nonce: bytes, label: str) -> bytes:
    """An SPDM GET_MEASUREMENTS request (37 bytes, ``nonce`` at 4..36) and its MEASUREMENTS
    response in a GB202 report's layout (``SPT_OPAQUE``, ``SPT_BLOCKS``) with synthetic values:
    the measurement blocks, the responder's nonce, the opaque data (CHIP_INFO, OPAQUE_DATA_VERSION
    1 and FEATURE_FLAG SPT as two-byte values, type 11 holding 0xaa, no PROTECTED_PCIE_STATUS, the
    other types filler bytes of their sizes) and a 96-byte signature."""

    def tlv(kind: int, value: bytes) -> bytes:
        return struct.pack("<HH", kind, len(value)) + value

    assert len(nonce) == 32
    request = bytes([0x11, 0xE0, 0x01, 0xFF]) + nonce + b"\x00"
    # Each block: index, specification (DMTF), size, then the DMTF value's type, size and digest.
    record = b"".join(
        bytes([index, 0x01])
        + struct.pack("<H", 51)
        + bytes([0x81])
        + struct.pack("<H", 48)
        + hashlib.sha384(f"{label}/measurement-{index}".encode()).digest()
        for index in range(1, SPT_BLOCKS + 1)
    )
    opaque = b"".join(
        tlv(kind, SPT_VALUES.get(kind) or _filler(f"{label}/opaque-{kind}", size))
        for kind, size in SPT_OPAQUE
    )
    response = (
        bytes([0x11, 0x60, 0x00, 0x00, SPT_BLOCKS])
        + len(record).to_bytes(3, "little")
        + record
        + hashlib.sha256(f"{label}/responder-nonce".encode()).digest()
        + struct.pack("<H", len(opaque))
        + opaque
        + hashlib.sha384(f"{label}/signature".encode()).digest() * 2
    )
    return request + response


def gpu_entry(label: str, nonce: bytes) -> dict:
    return {
        "arch": "BLACKWELL",
        "certificate": base64.b64encode(gpu_chain(label)).decode("ascii"),
        "evidence": base64.b64encode(spt_report(nonce, label)).decode("ascii"),
    }


# --- the synthetic inputs ------------------------------------------------------------------------


def _slug(model: str) -> str:
    return model.replace("/", "_")


def _chute_id(number: int) -> str:
    return f"0c0ffee0-5b70-4000-8000-0000000000c{number}"


def _instance_id(number: int, index: int) -> str:
    return f"0c0ffee0-5b70-4000-8000-{number:06x}{index + 1:06x}"


def _rows(m) -> list:
    return [
        m.measurement_row(label, name=name, gpus=gpus, expected=(gpu,))
        for label, name, gpus, gpu in ROWS
    ]


def _models() -> list:
    """The model list's entries: every model of the vectors and one plain model."""
    entries = [
        {
            "id": model,
            "root": model.removesuffix("-TEE"),
            "chute_id": _chute_id(number),
            "confidential_compute": True,
            "context_length": 131072,
        }
        for number, (model, _count) in enumerate((*NRAS, *SCAN), start=1)
    ]
    plain = {
        "id": "example/plain-model",
        "root": "example/plain-model",
        "chute_id": "0c0ffee0-5b70-4000-8000-0000000000c0",
        "confidential_compute": False,
        "context_length": 131072,
    }
    return [plain, *entries]


def _instances(m, model: str, number: int, count: int, nonce: str) -> list:
    """``(instance, evidence document)`` of each of the chute's instances under ``nonce``."""
    out = []
    for index in range(count):
        label = f"spt/{_slug(model)}/instance-{index}"
        instance = m.Instance(
            _instance_id(number, index), label, gpus=1, arch="BLACKWELL"
        )
        binding = m.ss.model_key_binding(nonce, instance.key)
        instance.gpu_entries = [gpu_entry(label, binding)]
        row = INSTANCE_ROWS[(number + index) % len(INSTANCE_ROWS)]
        out.append((instance, instance.evidence(nonce, row_label=row)))
    return out


def _evidence_body(m, documents: list) -> bytes:
    return m.compact(
        {"evidence": documents, "failed_instance_ids": [], "excluded_instance_ids": []}
    )


class _Signer:
    """The test NRAS signing its answers under ``kid`` (``e2ee_material.nras_answer``)."""

    def __init__(self, m, kid: str):
        self.nras, self.kid = m.test_nras(), kid
        self.key = _signing_keys(m)[kid][0]

    def token(self, claims: dict) -> str:
        return self.nras.token(claims, kid=self.kid, key=self.key)


def _signing_keys(m) -> dict:
    """``{kid: (key, signing certificate)}`` of the key set's keys under the test intermediate."""
    nras = m.test_nras()
    keys = {SIGNING_KIDS[0]: (nras.leaf_key, nras.leaf)}
    for kid in (SIGNING_KIDS[1], RETIRED_KID):
        key = m.p384(f"nras/{kid}")
        keys[kid] = (
            key,
            m.certificate(
                f"Test Attestation Service GPU {kid[-4:]}",
                key,
                "Test Attestation GPU Intermediate",
                nras.inter_key,
                ca=False,
                usage="sign",
            ),
        )
    return keys


def _key_set(m) -> bytes:
    nras = m.test_nras()
    keys = []
    for kid, (key, signing) in sorted(_signing_keys(m).items()):
        entry = nras.jwk(
            kid, chain=[m.b64(m.der(signing)), m.b64(m.der(nras.intermediate))]
        )
        numbers = key.public_key().public_numbers()
        entry["x"] = m.b64url(numbers.x.to_bytes(48, "big"))
        entry["y"] = m.b64url(numbers.y.to_bytes(48, "big"))
        keys.append(entry)
    keys.append(
        nras.jwk("nv-eat-kid-test-other", chain=[m.b64(m.der(nras.intermediate))])
    )
    return json.dumps({"keys": keys}).encode("utf-8")


class _Record:
    """One gateway record: its lines and bodies, written by ``write``."""

    def __init__(self, m, start):
        self.m, self.start = m, start
        self.lines: list = []
        self.bodies: dict = {}
        self.calls = 0

    def _line(self, stage: str, data: dict) -> int:
        seq = len(self.lines) + 1
        moment = self.start + timedelta(milliseconds=250 * seq)
        self.lines.append(
            {
                "seq": seq,
                "wall_time": moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "op": "model_call",
                "stage": stage,
                "data": data,
            }
        )
        return seq

    def _body(self, data: bytes) -> str:
        self.bodies[sha(data)] = data
        return sha(data)

    def accept(self, purpose: str, url: str, request: bytes, e2ee: dict | None) -> str:
        self.calls += 1
        call_id = f"call-{self.calls:05d}"
        data = {
            "call_id": call_id,
            "purpose": purpose,
            "method": self.m.ss.MODEL_CALL_METHODS[purpose],
            "logical_call_id": f"{purpose}-{self.calls:05d}",
            "wire_attempt": 1,
            "trial_id": None,
            "attempt": None,
            "provider": "chutes",
            "url": url,
            "request_sha256": self._body(request),
            "request_bytes": len(request),
            "reserved": {"requests": 0, "tokens": 0},
        }
        if e2ee is not None:
            data["e2ee"] = e2ee
        self._line("accept", data)
        return call_id

    def outcome(self, call_id: str, response: bytes, e2ee: dict | None = None) -> int:
        data = {
            "call_id": call_id,
            "status": "completed",
            "http_status": 200,
            "response_received": True,
            "response_sha256": self._body(response),
            "response_bytes": len(response),
            "withheld": None,
            "delivered": None,
            "usage": None,
            "tls_peer_spki_sha256": None,
            "error_code": None,
        }
        if e2ee is not None:
            data["e2ee"] = e2ee
        return self._line("outcome", data)

    def call(self, purpose, url, request, response, e2ee=None) -> str:
        call_id = self.accept(purpose, url, request, e2ee)
        self.outcome(call_id, response)
        return call_id

    def write(self, directory: Path) -> None:
        bodies = directory / "rec" / "bodies"
        bodies.mkdir(parents=True)
        for digest, data in self.bodies.items():
            (bodies / digest).write_bytes(data)
        (directory / RECORD_FILE).write_bytes(
            b"".join(self.m.compact(line) + b"\n" for line in self.lines)
        )


def _gateway(m, root: Path, model: str, number: int, count: int, rows: bytes) -> None:
    """The E2EE gateway record of one model's attestation: every instance of its chute checked,
    NVIDIA's answer on each instance's one GPU."""
    ss = m.ss
    start = m.v1.ISSUED_AT + timedelta(minutes=5 * number)
    record = _Record(m, start)
    chute = _chute_id(number)
    nonce = sha(f"spt/{_slug(model)}/evidence-nonce".encode())
    signer = _Signer(m, SIGNING_KIDS[0] if number == 1 else SIGNING_KIDS[1])
    ids = {
        "models": record.call(
            "models",
            "https://llm.chutes.ai/v1/models",
            m.get_request("/v1/models"),
            m.compact({"object": "list", "data": _models()}),
        ),
        "measurements": record.call(
            "measurements",
            ss.MEASUREMENTS_URL,
            m.get_request("/servers/tee/measurements"),
            rows,
        ),
    }
    url = ss.chute_evidence_url(chute, nonce)
    ids["evidence"] = record.accept(
        "evidence",
        url,
        m.get_request(url.split("api.chutes.ai", 1)[1]),
        {**dict.fromkeys(ss.ACCEPT_E2EE_KEYS), "chute_id": chute, "nonce": nonce},
    )
    pairs = _instances(m, model, number, count, nonce)
    listing = m.compact(
        {
            "instances": [
                {
                    "instance_id": instance.instance_id,
                    "e2e_pubkey": instance.key,
                    "nonces": [
                        sha(f"{instance.label}/invocation-nonce-{n}".encode())[:32]
                        for n in range(3)
                    ],
                }
                for instance, _document in pairs
            ],
            "nonce_expires_in": 60,
            "nonce_expires_at": m.ISSUED + 60,
        }
    )
    url = ss.e2e_instances_url(chute)
    ids["listing"] = record.call(
        "e2e_instances",
        url,
        m.get_request(url.split("api.chutes.ai", 1)[1]),
        listing,
        {**dict.fromkeys(ss.ACCEPT_E2EE_KEYS), "chute_id": chute},
    )
    tcb = ss.collateral_response(
        url=m.INTEL_TCB_URL,
        http_status=200,
        issuer_chain_header="TCB-Info-Issuer-Chain",
        issuer_chain="-----BEGIN%20CERTIFICATE-----%0Atest%0A",
        body=b'{"tcbInfo":{},"signature":"00"}',
    )
    ids["collateral"] = record.call(
        "collateral", m.INTEL_TCB_URL, m.get_request("/tdx/certification/v4/tcb"), tcb
    )
    verdicts = []
    for instance, document in pairs:
        quote = base64.b64decode(document["quote"])
        rd0 = ss.tdx_quote_fields(quote)["report_data"][:32].hex()
        request = json.dumps(
            {
                "nonce": rd0,
                "evidence_list": [
                    {"evidence": g["evidence"], "certificate": g["certificate"]}
                    for g in document["gpu_evidence"]
                ],
                "arch": "BLACKWELL",
                "claims_version": ss.NRAS_CLAIMS_VERSION,
            }
        ).encode("utf-8")
        gpu_call = record.call(
            "gpu_verdict",
            ss.NRAS_ATTEST_URL,
            request,
            m.nras_answer(signer, rd0, 1),
            {
                **dict.fromkeys(ss.ACCEPT_E2EE_KEYS),
                "chute_id": chute,
                "instance_id": instance.instance_id,
                "evidence_call_id": ids["evidence"],
                "nonce": rd0,
            },
        )
        verdicts.append((instance, quote, gpu_call))
    keys_call = record.call(
        "gpu_keys",
        ss.NRAS_JWKS_URL,
        m.get_request("/.well-known/jwks.json"),
        _key_set(m),
    )
    rows_list = json.loads(rows)
    items = []
    for instance, quote, gpu_call in verdicts:
        _index, row = first_row(rows_list, base64.b64encode(quote).decode("ascii"))
        item = m.verdict(
            instance,
            listing=ids["listing"],
            evidence_quote=quote,
            collateral=[ids["collateral"]],
            measurements=ids["measurements"],
            gpu_call=gpu_call,
            keys_call=keys_call,
            row=row,
            mode=ss.NVLE_MODE,
        )
        item["gpu"]["token_kid"] = signer.kid
        items.append(item)
    record.outcome(
        ids["evidence"],
        _evidence_body(m, [document for _instance, document in pairs]),
        {"instances": items},
    )
    record.write(root / f"{_slug(model)}-{start.strftime('%Y%m%dT%H%M%SZ')}")


def write_inputs(records: Path, scan: Path) -> None:
    """The synthetic gateway records (``records``) and scan bodies (``scan``)."""
    m = material()
    rows = m.compact(_rows(m))
    for number, (model, count) in enumerate(NRAS, start=1):
        _gateway(m, records, model, number, count, rows)
    scan.mkdir(parents=True, exist_ok=True)
    (scan / MEASUREMENTS).write_bytes(rows)
    (scan / MODELS).write_bytes(m.compact({"object": "list", "data": _models()}))
    for number, (model, count) in enumerate(SCAN, start=len(NRAS) + 1):
        nonce = sha(f"spt/{_slug(model)}/scan-nonce".encode())
        pairs = _instances(m, model, number, count, nonce)
        (scan / f"evidence-{_slug(model)}.json").write_bytes(
            _evidence_body(m, [document for _instance, document in pairs])
        )


def record_dirs(records: Path) -> list:
    """``(model, record directory name)`` of each ``nras`` model."""
    return [
        (model, path.name)
        for model, _count in NRAS
        for path in sorted(records.iterdir())
        if path.name.startswith(f"{_slug(model)}-")
    ]


# --- the vectors, read from the inputs as data -----------------------------------------------------


def registers(quote_b64: str) -> tuple[str, tuple[str, ...], str]:
    """``(MRTD, RTMR0-3, REPORTDATA[0:32])`` of a TDX quote v4 (or v5 with a TD report), upper-case
    hex for the registers (chutes-attest's offsets, as the shared module's ``tdx_quote_fields``).
    """
    raw = base64.b64decode(quote_b64, validate=True)
    version = int.from_bytes(raw[0:2], "little")
    start = 48 if version == 4 else 48 + 6
    body = raw[start : start + 584]
    assert len(body) == 584, "a TD report"
    mrtd = body[136:184].hex().upper()
    rtmrs = tuple(body[328 + 48 * n : 376 + 48 * n].hex().upper() for n in range(4))
    return mrtd, rtmrs, body[520:552].hex()


def first_row(rows: list, quote_b64: str) -> tuple[int, dict]:
    mrtd, rtmrs, _ = registers(quote_b64)
    for index, row in enumerate(rows):
        runtime = row["runtime_rtmrs"]
        if (
            row["mrtd"].upper() == mrtd
            and tuple(runtime[f"RTMR{n}"].upper() for n in range(4)) == rtmrs
        ):
            return index, row
    raise SystemExit("no measurement row matches the quote")


def chute_id(models: bytes, model: str) -> str:
    (entry,) = [item for item in json.loads(models)["data"] if item["id"] == model]
    return entry["chute_id"]


def nras_vector(root: Path, model: str, name: str) -> tuple[dict, dict, bytes]:
    record = root / name / RECORD_FILE
    raw = record.read_bytes()
    lines = [json.loads(line) for line in raw.splitlines()]

    def body(digest: str) -> bytes:
        data = (root / name / "rec" / "bodies" / digest).read_bytes()
        assert sha(data) == digest, digest
        return data

    accepts = {
        r["data"]["call_id"]: r
        for r in lines
        if r["op"] == "model_call" and r["stage"] == "accept"
    }
    outcomes = {
        r["data"]["call_id"]: r
        for r in lines
        if r["op"] == "model_call" and r["stage"] == "outcome"
    }
    (evidence_id,) = [
        c for c, a in accepts.items() if a["data"]["purpose"] == "evidence"
    ]
    evidence_outcome = outcomes[evidence_id]
    verdict = evidence_outcome["data"]["e2ee"]["instances"][0]
    evidence_body = body(evidence_outcome["data"]["response_sha256"])
    entries = json.loads(evidence_body)["evidence"]
    (position,) = [
        i for i, e in enumerate(entries) if e["instance_id"] == verdict["instance_id"]
    ]
    entry = entries[position]
    measurements_id = [
        c for c, a in accepts.items() if a["data"]["purpose"] == "measurements"
    ][0]
    rows_body = body(outcomes[measurements_id]["data"]["response_sha256"])
    row_index, row = first_row(json.loads(rows_body), entry["quote"])
    assert {k: row[k] for k in ("name", "version", "fingerprint")} == verdict[
        "measurement"
    ]
    models_id = [c for c, a in accepts.items() if a["data"]["purpose"] == "models"][0]
    chute = chute_id(body(outcomes[models_id]["data"]["response_sha256"]), model)
    gpu_call, keys_call = verdict["gpu_call_id"], verdict["gpu_keys_call_id"]
    answer = body(outcomes[gpu_call]["data"]["response_sha256"])
    keys_body = body(outcomes[keys_call]["data"]["response_sha256"])
    _, _, nonce = registers(entry["quote"])
    assert accepts[gpu_call]["data"]["e2ee"]["nonce"] == nonce

    def kid(token: str) -> str:
        head = token.split(".")[0]
        return json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))[
            "kid"
        ]

    overall, detached = json.loads(answer)
    kids = {kid(overall[1])} | {kid(token) for token in detached.values()}

    def call(call_id: str) -> dict:
        return {
            "accept": {
                "seq": accepts[call_id]["seq"],
                "wall_time": accepts[call_id]["wall_time"],
                "data": accepts[call_id]["data"],
            },
            "outcome": {
                "seq": outcomes[call_id]["seq"],
                "wall_time": outcomes[call_id]["wall_time"],
                "data": outcomes[call_id]["data"],
            },
        }

    vector = {
        "name": model,
        "kind": "nras",
        "model": model,
        "chute_id": chute,
        "instance_id": verdict["instance_id"],
        "source": {
            "record": f"{name}/{RECORD_FILE}",
            "record_sha256": sha(raw),
            "evidence_sha256": sha(evidence_body),
            "evidence_entry": position,
            "entry_canonical_sha256": canonical_sha(entry),
            "measurements_sha256": sha(rows_body),
            "measurement_row": row_index,
        },
        "evidence_call_id": evidence_id,
        # The evidence call's nonce. Not "evidence_nonce": that names the agent's derived
        # report-data slot, which fixtures never carry.
        "evidence_call_nonce": accepts[evidence_id]["data"]["e2ee"]["nonce"],
        "evidence_seq": evidence_outcome["seq"],
        "quote": entry["quote"],
        "gpu_evidence": entry["gpu_evidence"],
        "row": row,
        "verdict": verdict,
        "gpu_verdict": call(gpu_call),
        "gpu_keys": call(keys_call),
        "gpu_answer": base64.b64encode(answer).decode("ascii"),
        "token_kids": sorted(kids),
    }
    return vector, json.loads(keys_body), keys_body


def scan_vector(
    scan: Path, model: str, file: str, rows: list, rows_body: bytes
) -> dict:
    raw = (scan / file).read_bytes()
    entries = json.loads(raw)["evidence"]
    entry = entries[0]
    row_index, row = first_row(rows, entry["quote"])
    return {
        "name": model,
        "kind": "gpu_report",
        "model": model,
        "chute_id": chute_id((scan / MODELS).read_bytes(), model),
        "instance_id": entry["instance_id"],
        "source": {
            "scan_body": file,
            "scan_body_sha256": sha(raw),
            "evidence_entry": 0,
            "entries": len(entries),
            "entry_canonical_sha256": canonical_sha(entry),
            "measurements_sha256": sha(rows_body),
            "measurement_row": row_index,
        },
        "quote": entry["quote"],
        "gpu_evidence": entry["gpu_evidence"],
        "row": row,
    }


def vectors(records: Path, scan: Path) -> dict:
    """The vector document read from the gateway records and the scan bodies."""
    found, keys, keys_source = [], {}, set()
    for model, name in record_dirs(records):
        vector, jwks, keys_body = nras_vector(records, model, name)
        keys_source.add((sha(keys_body), len(jwks["keys"])))
        for item in jwks["keys"]:
            if item["kid"] in vector["token_kids"]:
                keys[item["kid"]] = item
        found.append(vector)
    assert [v["model"] for v in found] == [model for model, _count in NRAS]
    rows_body = (scan / MEASUREMENTS).read_bytes()
    assert {v["source"]["measurements_sha256"] for v in found} == {sha(rows_body)}
    rows = json.loads(rows_body)
    for model, _count in SCAN:
        found.append(
            scan_vector(scan, model, f"evidence-{_slug(model)}.json", rows, rows_body)
        )
    ((keys_sha256, keys_count),) = keys_source
    return {
        "schema": SCHEMA,
        "about": (
            "The shared module's I7 over synthetic single-GPU Blackwell instances (one RTX PRO "
            "6000 per pod, chip GB202, FEATURE_FLAG SPT, OPAQUE_DATA_VERSION 1, no "
            "PROTECTED_PCIE_STATUS) on 8-GPU measurement rows. Every byte is test material: "
            "the NRAS answers are signed by a test PKI, whose intermediate tests pin as the "
            "anchor. Generated by tests/fixtures/generate_sandbox_gpu_spt_vectors.py (its text "
            "says what each holds)."
        ),
        "measurements_sha256": sha(rows_body),
        "nras_keys": {
            "source_sha256": keys_sha256,
            "source_keys": keys_count,
            "keys": [keys[kid] for kid in sorted(keys)],
        },
        "vectors": found,
    }


def build() -> bytes:
    """The bytes of ``sandbox_gpu_spt_v1.json``."""
    with tempfile.TemporaryDirectory(prefix="spt-vectors-") as temporary:
        records, scan = Path(temporary) / "records", Path(temporary) / "scan"
        write_inputs(records, scan)
        document = vectors(records, scan)
    return (json.dumps(document, indent=1, sort_keys=True) + "\n").encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check", action="store_true", help="fail if the committed file differs"
    )
    args = parser.parse_args()
    data = build()
    if args.check:
        if not OUT.is_file() or OUT.read_bytes() != data:
            print(f"{OUT.name} differs from what the generator writes", file=sys.stderr)
            return 1
        print(f"{OUT.name}: unchanged")
        return 0
    OUT.write_bytes(data)
    print(f"wrote {OUT.name} ({len(data)} bytes, sha256 {sha(data)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
