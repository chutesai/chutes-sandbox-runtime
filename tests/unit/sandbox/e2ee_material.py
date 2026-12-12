"""Synthetic material for J13 and the e2ee record fields.

A run spec v3 Chutes model run (``sandbox_v4_vectors.RunView``: a v4 isolated runner session and
isolated agent and grader TDs) whose runner chain carries the model attestation calls (the models
lookup, the measurement list, the chute's evidence, the instance listing, Intel's collateral and
NVIDIA's verdict and key set) and end-to-end encrypted chat calls, with every body in the view.
Tests build an honest ``Run`` (``honest``), edit its steps or bodies, and sign it into a view
(``Run.view``).

Everything is synthetic and test-only: the TDX quotes are quote-shaped bytes (J13 does not verify
Intel's signature; that is I3, the offline verifier's), the GPU reports are SPDM-shaped bytes
carrying the opaque-data mode fields (Protected-PCIe HOPPER GPUs by default; ``arch="BLACKWELL"``
gives multi-GPU passthrough B300s), and the NVIDIA key set is a test PKI (a root, a pinned
intermediate, a signing leaf) whose intermediate tests pin by replacing
``NRAS_X5C_ANCHOR_SHA256S`` (``pinned_test_anchor``). EC keys derive from fixed labels, and the
test PKI's certificates and tokens are signed deterministically (RFC 6979), so the same inputs
give the same bytes: ``tests/fixtures/generate_sandbox_gpu_spt_vectors.py`` writes its committed
vectors from this material, and the test anchor is the same in every run.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import struct
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
for _root in (REPO / "src" / "chutes-sandbox-common", FIXTURES):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import generate_sandbox_fixtures as v1  # noqa: E402
import sandbox_runner_corpus as corpus  # noqa: E402
import sandbox_v4_vectors as v4  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import (  # noqa: E402
    decode_dss_signature,
)
from cryptography.x509.oid import NameOID  # noqa: E402

MODEL = "moonshotai/Kimi-K2.6-TEE"
PLAIN_MODEL = "deepseek-ai/DeepSeek-V3.2"
CHUTE_ID = "0c0ffee0-0000-4000-8000-00000000c1e7"
INSTANCE_IDS = (
    "0c0ffee0-0000-4000-8000-0000000000a1",
    "0c0ffee0-0000-4000-8000-0000000000a2",
)
GPUS = 2
ROW_NAME = "2xh200 [test]"
# What a run's GPUs are, by architecture: the row's GPU type and name, the mode the rule applies
# and the report's mode fields (FEATURE_FLAG, PROTECTED_PCIE_STATUS: None omits the TLV, as real
# B300 reports do).
ARCH = {
    "HOPPER": {
        "row": ROW_NAME,
        "gpu": "h200",
        "mode": "ppcie-per-gpu",
        "flag": 2,
        "status": b"\xaa",
    },
    "BLACKWELL": {
        "row": "2xb300 [test]",
        "gpu": "b300",
        "mode": "nvle",
        "flag": 1,
        "status": None,
    },
}
ROW_VERSION = "1.5.0"
POLICY_SHA256 = hashlib.sha256(b"nv-attest policy (test)").hexdigest()
NRAS_KID = "nv-eat-kid-test-0001"
# The records' wall clock starts at the fixtures' ISSUED_AT; NRAS's tokens are issued then.
ISSUED = int(v1.ISSUED_AT.timestamp())
INTEL_TCB_URL = (
    "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00806f050000"
)
INTEL_ROOT_CRL_URL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compact(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


# --- keys and certificates -----------------------------------------------------------------------


def p384(label: str) -> ec.EllipticCurvePrivateKey:
    order = int(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
        16,
    )
    seed = int.from_bytes(hashlib.sha512(label.encode()).digest(), "big")
    return ec.derive_private_key(seed % (order - 1) + 1, ec.SECP384R1())


def certificate(
    subject: str,
    key,
    issuer_name: str,
    issuer_key,
    *,
    ca: bool,
    path_length: int | None = None,
    usage: str | None = None,
    not_before: datetime = datetime(2026, 1, 1, tzinfo=timezone.utc),
    not_after: datetime = datetime(2030, 1, 1, tzinfo=timezone.utc),
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(key.public_key())
        .serial_number(
            int.from_bytes(hashlib.sha256(subject.encode()).digest()[:8], "big")
        )
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=path_length), critical=True
        )
    )
    if usage is not None:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=usage == "sign",
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=usage == "ca",
                crl_sign=usage == "ca",
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    return builder.sign(issuer_key, hashes.SHA384(), ecdsa_deterministic=True)


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def unreadable_certificate(
    kind: str, subject: str, key, issuer_name: str, issuer_key
) -> bytes:
    """The DER of a certificate, signed by ``issuer_key``, whose extensions ``cryptography``
    refuses outside ValueError when they are read: ``duplicate``, one
    extension named twice (a second extension's OID re-spelled as the subjectKeyIdentifier's,
    then the edited TBS signed again), raising ``DuplicateExtension``; ``x400``, a
    subjectAltName holding an x400Address, raising ``UnsupportedGeneralNameType``."""
    from cryptography.x509.oid import ExtensionOID, ObjectIdentifier

    def tlv(tag: int, value: bytes) -> bytes:
        size = len(value)
        if size < 0x80:
            return bytes([tag, size]) + value
        width = (size.bit_length() + 7) // 8
        return bytes([tag, 0x80 | width]) + size.to_bytes(width, "big") + value

    def name(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    identifier = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(issuer_name))
        .public_key(key.public_key())
        .serial_number(9)
        .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2030, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(identifier, critical=False)
    )
    if kind == "duplicate":
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                ObjectIdentifier("2.5.29.13"), identifier.public_bytes()
            ),
            critical=False,
        )
    else:
        # GeneralNames ::= SEQUENCE { x400Address [3] ORAddress } (empty).
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME, b"\x30\x02\xa3\x00"
            ),
            critical=False,
        )
    raw = der(builder.sign(issuer_key, hashes.SHA384()))
    if kind == "duplicate":
        assert raw.count(b"\x06\x03\x55\x1d\x0d") == 1
        edited = raw.replace(b"\x06\x03\x55\x1d\x0d", b"\x06\x03\x55\x1d\x0e")
        tbs = x509.load_der_x509_certificate(edited).tbs_certificate_bytes
        # Certificate ::= SEQUENCE { tbs, ecdsa-with-SHA384, BIT STRING signature }.
        algorithm = bytes.fromhex("300a06082a8648ce3d040303")
        signature = issuer_key.sign(tbs, ec.ECDSA(hashes.SHA384()))
        raw = tlv(0x30, tbs + algorithm + tlv(0x03, b"\x00" + signature))
    return raw


@dataclass
class Nras:
    """A test NRAS: a root (not served), an intermediate (pinned) and a signing leaf; its key
    set (``jwks``) and ES384 tokens (``token``)."""

    label: str = "nras"
    leaf_options: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.root_key = p384(f"{self.label}/root")
        self.inter_key = p384(f"{self.label}/intermediate")
        self.leaf_key = p384(f"{self.label}/leaf")
        self.root = certificate(
            "Test Attestation CA",
            self.root_key,
            "Test Attestation CA",
            self.root_key,
            ca=True,
            usage="ca",
        )
        self.intermediate = certificate(
            "Test Attestation GPU Intermediate",
            self.inter_key,
            "Test Attestation CA",
            self.root_key,
            ca=True,
            path_length=0,
            usage="ca",
        )
        options = {"ca": False, "usage": "sign", **self.leaf_options}
        self.leaf = certificate(
            "Test Attestation Service GPU",
            self.leaf_key,
            "Test Attestation GPU Intermediate",
            self.inter_key,
            **options,
        )
        self.anchor = sha(der(self.intermediate))

    def jwk(self, kid: str = NRAS_KID, chain: list | None = None) -> dict:
        numbers = self.leaf_key.public_key().public_numbers()
        return {
            "kty": "EC",
            "crv": "P-384",
            "kid": kid,
            "x": b64url(numbers.x.to_bytes(48, "big")),
            "y": b64url(numbers.y.to_bytes(48, "big")),
            "x5c": (
                chain
                if chain is not None
                else [b64(der(self.leaf)), b64(der(self.intermediate))]
            ),
        }

    def jwks(self) -> dict:
        return {
            "keys": [
                self.jwk("nv-eat-kid-test-other", chain=[b64(der(self.intermediate))]),
                self.jwk(),
            ]
        }

    def token(
        self, claims: dict, *, kid: str = NRAS_KID, key=None, alg: str = "ES384"
    ) -> str:
        head = b64url(compact({"kid": kid, "alg": alg}))
        body = b64url(compact(claims))
        signed = (key or self.leaf_key).sign(
            f"{head}.{body}".encode(),
            ec.ECDSA(hashes.SHA384(), deterministic_signing=True),
        )
        r, s = decode_dss_signature(signed)
        return f"{head}.{body}.{b64url(r.to_bytes(48, 'big') + s.to_bytes(48, 'big'))}"


# --- the TDX quote, the GPU reports, the instance's evidence ---------------------------------------


def tdx_quote(
    report_data: bytes, mrtd: bytes, rtmrs: tuple, *, version: int = 4
) -> bytes:
    """Quote-shaped bytes at chutes-attest's offsets: header (48), TD report, signature section."""
    td = bytearray(584)
    td[136:184] = mrtd
    for index, value in enumerate(rtmrs):
        td[328 + 48 * index : 376 + 48 * index] = value
    td[520:584] = report_data
    header = struct.pack("<HHI", version, 2, 0x81) + bytes(40)
    body = bytes(td) if version == 4 else struct.pack("<HI", 2, 584) + bytes(td)
    signature = b"\x5a" * 64
    return header + body + struct.pack("<I", len(signature)) + signature


def tlv(kind: int, value: bytes) -> bytes:
    return struct.pack("<HH", kind, len(value)) + value


def gpu_report(
    nonce: bytes,
    *,
    flag: int | None = 2,
    version: int | None = 1,
    status: bytes | None = b"\xaa",
) -> bytes:
    """An SPDM GET_MEASUREMENTS request (37 bytes) and MEASUREMENTS response: a
    measurement record, the requester nonce, the opaque-data TLVs (FEATURE_FLAG unless
    ``flag`` is None, OPAQUE_DATA_VERSION unless ``version`` is None, PROTECTED_PCIE_STATUS
    unless ``status`` is None, a switch PDI list) and a signature."""
    request = b"\x11\xe0" + bytes(35)
    record = b"\x01" * 24
    opaque = (
        (b"" if flag is None else tlv(36, bytes([flag])))
        + (b"" if version is None else tlv(34, bytes([version])))
        + (b"" if status is None else tlv(21, status))
        + tlv(22, bytes(range(32)))
    )
    response = (
        bytes([0x11, 0x60, 0, 0, 1])
        + len(record).to_bytes(3, "little")
        + record
        + nonce
        + len(opaque).to_bytes(2, "little")
        + opaque
        + b"\x02" * 96
    )
    return request + response


def mlkem_key(label: str) -> str:
    raw = b"".join(hashlib.sha256(f"{label}/{n}".encode()).digest() for n in range(37))[
        :1184
    ]
    return b64(raw)


def registers(label: str) -> tuple:
    mrtd = hashlib.sha384(f"{label}/mrtd".encode()).digest()
    rtmrs = tuple(
        hashlib.sha384(f"{label}/rtmr{n}".encode()).digest() for n in range(4)
    )
    return mrtd, rtmrs


def measurement_row(
    label: str, *, name: str = ROW_NAME, gpus: int = GPUS, expected=("h200",)
) -> dict:
    mrtd, rtmrs = registers(label)
    boot = {
        f"RTMR{n}": hashlib.sha384(f"{label}/boot{n}".encode()).hexdigest().upper()
        for n in range(4)
    }
    return {
        "version": ROW_VERSION,
        "name": name,
        "mrtd": mrtd.hex().upper(),
        "boot_rtmrs": boot,
        "runtime_rtmrs": {f"RTMR{n}": rtmrs[n].hex().upper() for n in range(4)},
        "expected_gpus": list(expected),
        "gpu_count": gpus,
        "fingerprint": hashlib.sha256(label.encode()).hexdigest()[:16],
    }


@dataclass
class Instance:
    """One Chutes instance: its key, attestation certificate, quote and GPU evidence for a nonce."""

    instance_id: str
    label: str
    gpus: int = GPUS
    arch: str = "HOPPER"
    # ``gpu_report`` keywords over the architecture's (``{"flag": 0}`` for a
    # Blackwell GPU signing SPT); None keeps the architecture's report. ``gpu_entries``: GPU
    # evidence entries used as they are (a vector's), in place of the built ones.
    report: dict | None = None
    gpu_entries: list | None = None

    def __post_init__(self) -> None:
        self.key = mlkem_key(self.label)
        self.cert_key = p384(f"{self.label}/attestation")
        self.cert = certificate(
            f"attestation {self.label}",
            self.cert_key,
            f"attestation {self.label}",
            self.cert_key,
            ca=False,
        )

    @property
    def key_sha256(self) -> str:
        return sha(base64.b64decode(self.key))

    def spki_sha256(self) -> bytes:
        return hashlib.sha256(
            self.cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).digest()

    def evidence(self, nonce: str, *, row_label: str = "tee-row") -> dict:
        binding = ss.model_key_binding(nonce, self.key)
        mrtd, rtmrs = registers(row_label)
        quote = tdx_quote(binding + self.spki_sha256(), mrtd, rtmrs)
        gpus = [
            {
                "certificate": b64(
                    f"-----BEGIN CERTIFICATE-----\n{self.label} GPU {n}\n-----END CERTIFICATE-----\n".encode()
                ),
                "evidence": b64(
                    gpu_report(
                        binding,
                        **{
                            "flag": ARCH[self.arch]["flag"],
                            "status": ARCH[self.arch]["status"],
                            **(self.report or {}),
                        },
                    )
                ),
                "arch": self.arch,
            }
            for n in range(self.gpus)
        ]
        if self.gpu_entries is not None:
            gpus = copy.deepcopy(self.gpu_entries)
        attested = {
            "evidence": {"quote": b64(quote), "nvtrust_evidence": json.dumps(gpus)},
            "nonce": nonce,
        }
        return {
            "tee_type": "tdx",
            "quote": b64(quote),
            "gpu_evidence": gpus,
            "instance_id": self.instance_id,
            "certificate": b64(der(self.cert)),
            "signature": b64(b"\x01" * 256),
            "attested_body": b64(compact(attested)),
        }


# --- the run ------------------------------------------------------------------------------------


@dataclass
class Step:
    """One runner record (``accept``, ``outcome``, ``event``) or one direct egress connection
    (``conn``), named for tests; ``trial`` places it after that trial's dispositions."""

    name: str
    what: str
    kind: str
    data: dict
    trial: str | None = None


class _View(v4.RunView):
    def __init__(self, run: "Run", *args, **kw):
        super().__init__(*args, **kw)
        self.run = run

    def runner_records(self) -> list:
        session = self.runner["session"]
        ch = v4.RunnerChainV4(session, self.runner["transcript_key"])
        model = self.spec.get("model")
        provider = None if model is None else model["provider"]
        ch.start(provider=provider)
        ch.event(
            "run_open",
            corpus._run_open_data(
                run_id=v4.RUN_ID,
                run_spec_sha256=ss.canonical_sha256(self.spec),
                agent=self.spec["agent"],
                provider=provider,
                model=None if model is None else model["model"],
            ),
        )
        self.run.write(ch, None)
        opened: list = []
        for kind, data in self.dispositions:
            if data["trial_id"] not in opened:
                if opened:
                    self.run.write(ch, opened[-1])
                opened.append(data["trial_id"])
                ch.event(
                    "trial_open",
                    {
                        "trial_id": data["trial_id"],
                        "task_id": self.spec["tasks"][0]["task_id"],
                        "attempt": 1,
                        "set_id": self.spec["set"]["set_id"],
                        "grading_mode": self.spec["set"]["grading_mode"],
                    },
                )
            ch.event(kind, data)
        if opened:
            self.run.write(ch, opened[-1])
        if self.runner_closed:
            ch.close_s1()
        return ch.entries


class Run:
    """A run spec v3 run of ``provider``/``model`` with ``trials`` (each an isolated agent and
    grader), its runner chain written from ``steps`` and its bodies (``bodies``)."""

    def __init__(
        self,
        name: str = "e2ee",
        *,
        provider: str = "chutes",
        model: str = MODEL,
        trials: tuple = (v4.TRIAL_ID,),
        closed: bool = True,
    ):
        spec = v4.run_spec(agent="terminus-2", boundary={"mode": "isolated"})
        spec["model"] = {**spec["model"], "provider": provider, "model": model}
        runner = v4.runner_session_v4(
            "tdx",
            label=f"e2ee/{name}/runner",
            run_id=v4.RUN_ID,
            run_spec_sha256=ss.canonical_sha256(spec),
            provider=provider,
        )
        self.rv = _View(self, f"e2ee-{name}", spec, runner=runner)
        for trial_id in trials:
            self.rv.isolated("agent", trial_id=trial_id)
            self.rv.isolated("grader", trial_id=trial_id)
        self.rv.runner_closed = closed
        self.provider, self.model, self.trials = provider, model, trials
        self.session_sha256 = ss.session_sha256(runner["session"])
        self.steps: list = []
        self.bodies: dict = {}
        self.refs: dict = {}
        self.calls = 0
        self.drop_bodies: set = set()

    # bodies and records ----------------------------------------------------------------------

    def body(self, kind: str, data: bytes) -> dict:
        self.bodies[sha(data)] = data
        self.refs[(kind, sha(data))] = len(data)
        return {"sha256": sha(data), "bytes": len(data)}

    def step(
        self, name: str, what: str, kind: str, data: dict, trial: str | None = None
    ) -> Step:
        item = Step(name, what, kind, data, trial)
        self.steps.append(item)
        return item

    def named(self, name: str) -> Step:
        (item,) = [s for s in self.steps if s.name == name]
        return item

    def call_id(self) -> str:
        self.calls += 1
        return f"m-{self.calls:04d}"

    def accept(
        self,
        name: str,
        purpose: str,
        url: str,
        request: bytes,
        *,
        trial: str | None = None,
        e2ee: dict | None = None,
        reserved: tuple = (0, 0),
        logical: str | None = None,
        wire: int = 1,
        call_id: str | None = None,
    ) -> str:
        call_id = call_id or self.call_id()
        digest = self.body("model_request", request)
        data = {
            "call_id": call_id,
            "purpose": purpose,
            "method": ss.MODEL_CALL_METHODS[purpose],
            "logical_call_id": logical or call_id,
            "wire_attempt": wire,
            "trial_id": trial,
            "attempt": None if trial is None else 1,
            "provider": self.provider,
            "url": url,
            "request_sha256": digest["sha256"],
            "request_bytes": digest["bytes"],
            "reserved": {"requests": reserved[0], "tokens": reserved[1]},
        }
        if e2ee is not None:
            data["e2ee"] = e2ee
        self.step(f"{name}.accept", "accept", "model_call", data, trial)
        host = url.split("/")[2]
        self.step(f"{name}.conn", "conn", "egress", {"name": host}, trial)
        return call_id

    def outcome(
        self,
        name: str,
        call_id: str,
        purpose: str,
        response: bytes | None,
        *,
        trial: str | None = None,
        status: str = "completed",
        http_status: int = 200,
        e2ee: dict | None = None,
        usage: dict | None = None,
    ) -> None:
        digest = (
            self.body(ss.MODEL_RESPONSE_KINDS[purpose], response)
            if response is not None
            else None
        )
        data = {
            "call_id": call_id,
            "status": status,
            "http_status": http_status if response is not None else None,
            "response_received": response is not None,
            "response_sha256": digest["sha256"] if digest else None,
            "response_bytes": digest["bytes"] if digest else None,
            "withheld": None,
            "delivered": None,
            "usage": usage,
            "tls_peer_spki_sha256": "4" * 64,
            "error_code": None if status == "completed" else f"upstream_{http_status}",
        }
        if e2ee is not None:
            data["e2ee"] = e2ee
        self.step(f"{name}.outcome", "outcome", "model_call", data, trial)

    def call(
        self, name: str, purpose: str, url: str, request: bytes, response: bytes, **kw
    ) -> str:
        trial = kw.pop("trial", None)
        e2ee = kw.pop("e2ee", None)
        call_id = self.accept(name, purpose, url, request, trial=trial, e2ee=e2ee)
        self.outcome(name, call_id, purpose, response, trial=trial, **kw)
        return call_id

    def write(self, ch, trial: str | None) -> None:
        for item in self.steps:
            if item.trial != trial:
                continue
            if item.what == "conn":
                ch.provider_conn(item.data["name"])
            elif item.what == "event":
                ch.event(item.kind, item.data)
            elif item.what == "accept":
                ch.accept(item.kind, item.data)
            else:
                ch.outcome(item.kind, item.data)

    def view(self) -> dict:
        view = self.rv.view()
        view["body_refs"] = [
            {"kind": kind, "sha256": digest, "bytes": size}
            for (kind, digest), size in sorted(self.refs.items())
        ]
        view["blobs"] = {digest: len(data) for digest, data in self.bodies.items()}
        view["bodies"] = {
            digest: b64(data)
            for digest, data in self.bodies.items()
            if digest not in self.drop_bodies
        }
        return view


def get_request(path: str) -> bytes:
    return ss.canonical({"method": "GET", "path": path})


def model_list(model: str = MODEL, **entry) -> bytes:
    item = {
        "id": model,
        "root": "moonshotai/Kimi-K2.6",
        "chute_id": CHUTE_ID,
        "confidential_compute": True,
        "context_length": 262144,
        **entry,
    }
    other = {
        "id": "zai-org/GLM-5.1-TEE",
        "chute_id": "0c0ffee0-0000-4000-8000-00000000c1e8",
        "confidential_compute": True,
    }
    return compact({"object": "list", "data": [other, item]})


def chat_reply(model: str = MODEL, text: str = "ok") -> bytes:
    return compact(
        {
            "id": "chatcmpl-test",
            "object": "chat.completion",
            "model": model,
            "choices": [
                {"index": 0, "message": {"role": "assistant", "content": text}}
            ],
            "usage": {"prompt_tokens": 9, "completion_tokens": 1, "total_tokens": 10},
        }
    )


def nras_answer(
    nras: Nras,
    nonce: str,
    gpus: int,
    *,
    overall: dict | None = None,
    device: dict | None = None,
    issued: int = ISSUED,
) -> bytes:
    detached = {}
    for n in range(gpus):
        claims = {
            "iss": ss.NRAS_ISSUER,
            "iat": issued,
            "nbf": issued,
            "exp": issued + 3600,
            "eat_nonce": nonce,
            "measres": "success",
            "x-nvidia-gpu-attestation-report-nonce-match": True,
            "x-nvidia-gpu-attestation-report-signature-verified": True,
            "ueid": str(1000 + n),
            **(device or {}),
        }
        detached[f"GPU-{n}"] = nras.token(claims)
    claims = {
        "sub": "NVIDIA-PLATFORM-ATTESTATION",
        "x-nvidia-ver": "3.0",
        "iss": ss.NRAS_ISSUER,
        "iat": issued,
        "nbf": issued,
        "exp": issued + 3600,
        "eat_nonce": nonce,
        "x-nvidia-overall-att-result": True,
        "jti": "test-jti",
        "submods": {
            name: ["DIGEST", ["SHA-256", sha(token.encode())]]
            for name, token in detached.items()
        },
        **(overall or {}),
    }
    return compact([["JWT", nras.token(claims)], detached])


def verdict(
    instance: Instance,
    *,
    listing: str,
    evidence_quote: bytes,
    collateral: list,
    measurements: str,
    gpu_call: str,
    keys_call: str,
    row: dict,
    mode: str = "ppcie-per-gpu",
    **over,
) -> dict:
    item = {
        "instance_id": instance.instance_id,
        "e2e_pubkey_sha256": instance.key_sha256,
        "listing_call_id": listing,
        "verdict": "pass",
        "checks": {name: "pass" for name in ss.INSTANCE_CHECKS},
        "quote_sha256": sha(evidence_quote),
        "tcb_status": "UpToDate",
        "collateral": {
            "tcb_info": {
                "issue_date": "2026-10-08T00:00:00Z",
                "next_update": "2026-11-07T00:00:00Z",
                "evaluation_data_number": 19,
            },
            "qe_identity": {
                "issue_date": "2026-10-08T00:00:00Z",
                "next_update": "2026-11-07T00:00:00Z",
                "evaluation_data_number": 19,
            },
        },
        "collateral_sha256": sha(b"assembled collateral (test)"),
        "collateral_call_ids": collateral,
        "measurements_call_id": measurements,
        "measurement": {
            "name": row["name"],
            "version": row["version"],
            "fingerprint": row["fingerprint"],
        },
        "gpu_count": instance.gpus,
        "gpu": {
            "verifier": "nras",
            "mode": mode,
            "expected_gpu_count": row["gpu_count"],
            "switch_evidence": "absent",
            "claims_version": "3.0",
            "policy_sha256": POLICY_SHA256,
            "token_kid": NRAS_KID,
        },
        "gpu_call_id": gpu_call,
        "gpu_keys_call_id": keys_call,
        # chutes-sandboxes' runner names the shared VM of a passed one-GPU Blackwell instance
        # (client 0.5.2, ``checks.verify_instance``); J13 reads no detail.
        "detail": (
            f"I1-I7 pass; I7 {mode}, shared VM: 1 of {row['gpu_count']} GPUs attested (SPT)"
            if mode == ss.NVLE_MODE and instance.gpus == 1 and row["gpu_count"] != 1
            else "I1-I7 pass"
        ),
    }
    item.update(over)
    return item


_NRAS: list = []


def test_nras() -> Nras:
    """The one test NRAS of a test session; ``pinned_test_anchor`` pins its intermediate (the
    same digest in every run: its certificates are signed deterministically)."""
    if not _NRAS:
        _NRAS.append(Nras())
    return _NRAS[0]


def pinned_test_anchor(monkeypatch) -> None:
    monkeypatch.setattr(ss, "NRAS_X5C_ANCHOR_SHA256S", (test_nras().anchor,))


class E2eeRun(Run):
    """``Run`` with the honest prepare of a Chutes TEE model run: the
    models lookup, the measurement list, the chute's evidence (its outcome after the listing, the
    collateral and the NRAS calls, carrying one verdict per checked instance), run_limits with
    ``model_attestation``; and ``chats`` end-to-end encrypted chat calls per trial."""

    def __init__(
        self,
        name: str = "e2ee",
        *,
        chats: int = 1,
        instances: int = 1,
        nras: Nras | None = None,
        prepare: bool = True,
        arch: str = "HOPPER",
        gpus: int = GPUS,
        report: dict | None = None,
        row: dict | None = None,
        gpu_entries: list | None = None,
        **kw,
    ):
        """``gpus`` each instance's GPUs, ``report`` their ``gpu_report`` keywords, ``row`` the
        matched row's ``measurement_row`` keywords (name, gpus, expected) over the
        architecture's (one Blackwell GPU signing SPT on an 8-GPU row, say);
        ``gpu_entries`` GPU evidence entries every instance carries as they are."""
        super().__init__(name, **kw)
        self.nras = nras or test_nras()
        self.arch = arch
        self.instances = [
            Instance(
                INSTANCE_IDS[n],
                f"{name}/instance-{n}",
                gpus=gpus,
                arch=arch,
                report=report,
                gpu_entries=gpu_entries,
            )
            for n in range(instances)
        ]
        self.row = measurement_row(
            "tee-row",
            **{
                "name": ARCH[arch]["row"],
                "gpus": gpus,
                "expected": (ARCH[arch]["gpu"],),
                **(row or {}),
            },
        )
        self.rows = [
            measurement_row(
                "other-row", name="8xh100 [other]", gpus=8, expected=("h100",)
            ),
            self.row,
        ]
        self.nonce = ss.model_evidence_nonce(self.session_sha256, CHUTE_ID)
        self.ids: dict = {}
        if prepare:
            self.prepare()
            for trial in self.trials:
                for n in range(chats):
                    self.chat(trial, n)

    def prepare(self) -> None:
        ids = self.ids
        ids["models"] = self.call(
            "models",
            "models",
            "https://llm.chutes.ai/v1/models",
            get_request("/v1/models"),
            model_list(self.model),
        )
        measurements = compact(self.rows)
        ids["measurements"] = self.call(
            "measurements",
            "measurements",
            ss.MEASUREMENTS_URL,
            get_request("/servers/tee/measurements"),
            measurements,
        )
        self.measurements_body = measurements
        url = ss.chute_evidence_url(CHUTE_ID, self.nonce)
        ids["evidence"] = self.accept(
            "evidence",
            "evidence",
            url,
            get_request(url.split("api.chutes.ai", 1)[1]),
            e2ee={
                **dict.fromkeys(ss.ACCEPT_E2EE_KEYS),
                "chute_id": CHUTE_ID,
                "nonce": self.nonce,
            },
        )
        self.documents = {i.instance_id: i.evidence(self.nonce) for i in self.instances}
        self.evidence_answer = {
            "evidence": list(self.documents.values()),
            "failed_instance_ids": [],
            "excluded_instance_ids": [],
        }
        listing = compact(
            {
                "instances": [
                    {
                        "instance_id": i.instance_id,
                        "e2e_pubkey": i.key,
                        "nonces": [
                            f"nonce-token-{n:02d}-{i.label[-1]}abcdefghij"
                            for n in range(3)
                        ],
                    }
                    for i in self.instances
                ],
                "nonce_expires_in": 60,
                "nonce_expires_at": ISSUED + 60,
            }
        )
        url = ss.e2e_instances_url(CHUTE_ID)
        ids["listing"] = self.call(
            "listing",
            "e2e_instances",
            url,
            get_request(url.split("api.chutes.ai", 1)[1]),
            listing,
            e2ee={**dict.fromkeys(ss.ACCEPT_E2EE_KEYS), "chute_id": CHUTE_ID},
        )
        tcb = ss.collateral_response(
            url=INTEL_TCB_URL,
            http_status=200,
            issuer_chain_header="TCB-Info-Issuer-Chain",
            issuer_chain="-----BEGIN%20CERTIFICATE-----%0Atest%0A",
            body=b'{"tcbInfo":{},"signature":"00"}',
        )
        root = ss.collateral_response(
            url=INTEL_ROOT_CRL_URL,
            http_status=200,
            issuer_chain_header=None,
            issuer_chain=None,
            body=b"\x30\x03\x02\x01\x00",
        )
        ids["collateral"] = [
            self.call(
                "collateral.tcb",
                "collateral",
                INTEL_TCB_URL,
                get_request("/tdx/certification/v4/tcb"),
                tcb,
            ),
            self.call(
                "collateral.root",
                "collateral",
                INTEL_ROOT_CRL_URL,
                get_request("/IntelSGXRootCA.der"),
                root,
            ),
        ]
        self.jwks = compact(self.nras.jwks())
        ids["gpu_keys"] = self.call(
            "gpu_keys",
            "gpu_keys",
            ss.NRAS_JWKS_URL,
            get_request("/.well-known/jwks.json"),
            self.jwks,
        )
        verdicts = []
        for instance in self.instances:
            document = self.documents[instance.instance_id]
            quote = base64.b64decode(document["quote"])
            rd0 = ss.tdx_quote_fields(quote)["report_data"][:32].hex()
            request = compact(
                {
                    "nonce": rd0,
                    "evidence_list": [
                        {"evidence": g["evidence"], "certificate": g["certificate"]}
                        for g in document["gpu_evidence"]
                    ],
                    "arch": self.arch,
                    "claims_version": "3.0",
                }
            )
            gname = f"gpu_verdict.{instance.instance_id[-2:]}"
            gpu_call = self.call(
                gname,
                "gpu_verdict",
                ss.NRAS_ATTEST_URL,
                request,
                nras_answer(self.nras, rd0, instance.gpus),
                e2ee={
                    **dict.fromkeys(ss.ACCEPT_E2EE_KEYS),
                    "chute_id": CHUTE_ID,
                    "instance_id": instance.instance_id,
                    "evidence_call_id": ids["evidence"],
                    "nonce": rd0,
                },
            )
            ids[gname] = gpu_call
            verdicts.append(
                verdict(
                    instance,
                    listing=ids["listing"],
                    evidence_quote=quote,
                    collateral=ids["collateral"],
                    measurements=ids["measurements"],
                    gpu_call=gpu_call,
                    keys_call=ids["gpu_keys"],
                    row=self.row,
                    mode=ARCH[self.arch]["mode"],
                )
            )
        self.outcome(
            "evidence",
            ids["evidence"],
            "evidence",
            compact(self.evidence_answer),
            e2ee={"instances": verdicts},
        )
        self.step(
            "run_limits",
            "event",
            "run_limits",
            {
                "max_input_tokens": 262144,
                "max_output_tokens": 16384,
                "source_call_id": ids["models"],
                "model_attestation": {
                    "required": True,
                    "measurements_call_id": ids["measurements"],
                    "measurements_sha256": sha(measurements),
                    "measurements_bytes": len(measurements),
                },
            },
        )

    def chat(
        self,
        trial: str,
        n: int,
        *,
        instance: Instance | None = None,
        reply: bytes | None = None,
    ) -> str:
        instance = instance or self.instances[0]
        request = compact(
            {
                "model": self.model,
                "messages": [{"role": "user", "content": f"{trial} {n}"}],
                "max_tokens": 16,
            }
        )
        blob_out = hashlib.sha256(b"sent blob" + request).digest() * 40
        reply = reply if reply is not None else chat_reply(self.model, f"reply {n}")
        blob_in = hashlib.sha256(b"received blob" + reply).digest() * 40
        name = f"chat.{trial}.{n}"
        call_id = self.accept(
            name,
            "chat",
            ss.E2EE_INVOKE_URL,
            request,
            trial=trial,
            reserved=(1, 20000),
            e2ee={
                "chute_id": CHUTE_ID,
                "instance_id": instance.instance_id,
                "e2e_pubkey_sha256": instance.key_sha256,
                "evidence_call_id": self.ids["evidence"],
                "nonce": f"invocation-nonce-{n:04d}-{trial[-4:]}",
                "ciphertext_sha256": sha(blob_out),
                "ciphertext_bytes": len(blob_out),
                "e2e_path": ss.E2EE_PATH,
            },
        )
        self.outcome(
            name,
            call_id,
            "chat",
            reply,
            trial=trial,
            usage={"prompt_tokens": 9, "completion_tokens": 1, "total_tokens": 10},
            e2ee={
                "aead": "ok",
                "ciphertext_sha256": sha(blob_in),
                "ciphertext_bytes": len(blob_in),
                "response_model": json.loads(reply)["model"],
            },
        )
        return call_id

    # edits -------------------------------------------------------------------------------------

    def evidence_verdict(self, index: int = 0) -> dict:
        return self.named("evidence.outcome").data["e2ee"]["instances"][index]

    def replace_response(self, name: str, purpose: str, data: bytes) -> None:
        """Store ``data`` as the response of step ``name`` (its outcome names the new digest)."""
        outcome = self.named(f"{name}.outcome").data
        digest = self.body(ss.MODEL_RESPONSE_KINDS[purpose], data)
        outcome["response_sha256"], outcome["response_bytes"] = (
            digest["sha256"],
            digest["bytes"],
        )

    def replace_request(self, name: str, data: bytes) -> None:
        accept = self.named(f"{name}.accept").data
        digest = self.body("model_request", data)
        accept["request_sha256"], accept["request_bytes"] = (
            digest["sha256"],
            digest["bytes"],
        )

    def rewrite_evidence(self, edit) -> None:
        """Apply ``edit(answer)`` to the chute's evidence answer and store it as the evidence
        call's response."""
        answer = copy.deepcopy(self.evidence_answer)
        edit(answer)
        self.replace_response("evidence", "evidence", compact(answer))

    def gpu_name(self, index: int = 0) -> str:
        return f"gpu_verdict.{self.instances[index].instance_id[-2:]}"


def rows(view: dict, rule: str = "J13") -> list:
    return [
        (item["result"], item["trial_id"])
        for item in ss.crosscheck(view)["rules"]
        if item["id"] == rule
    ]


def j13(view: dict) -> list:
    return rows(view, "J13")


def epoch(moment: datetime) -> int:
    return int(moment.timestamp())


ONE_HOUR = timedelta(hours=1)
