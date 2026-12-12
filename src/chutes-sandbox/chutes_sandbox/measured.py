"""The measured sandbox configuration under ``/etc/chutes-sandbox``, as the agent reads
it at start. Each file is baked by ``roles/sandbox-node`` and covered by the image measurement;
its sha256 enters the session.

* ``mirror.json``: ``{endpoint: "<IPv4 address>:<port>", repository_prefix: "sandbox/"}``; the
  endpoint's address is also the target of the agent's member-address route lookup
  (``mirror_host``: no stack address in measured code);
* ``platform-endpoints.json``: ``chutes.sandbox-platform-endpoints.v1`` (canonical JSON);
* ``dns-upstreams.json``: ``[{address, port, server_name}]`` (canonical JSON), the pinned DoT
  resolvers, and ``ca-bundle.pem``, their trust anchors;
* ``sandbox-api-client.crt``: the public sandbox-api client certificate sandboxd pins;
* ``egress-manifest.json``: canonical ``[{path, sha256}]`` of the installed egress and common
  packages; ``egress_service_sha256`` is its sha256;
* ``/etc/containers/certs.d/<mirror endpoint>/ca.crt``: the validator CA podman trusts for the
  mirror;
* ``api-endpoint.json``: ``{address, port}`` (canonical JSON), sandbox-api's VPC listener, which
  only a runner TD's relay may reach; the agent reads it back into a
  runner session's ``egress.api_endpoint`` and the runner table's API rule. Other roles never
  use it.
* ``platform-shapes.json``: canonical
  ``[{machine_type, provider, tee_type, vcpus}]``, ascending by ``vcpus`` then machine type, the
  member shapes the image is built for: one TEE's rows of ``ss.SHAPES_V4``, isolated and shared
  alike (one image per TEE carries both classes). The agent picks the row for its CPU count
  (``select_shape``) and refuses a command when no row, or more than one, names that count. It
  refuses a start when the file is absent, when its ``tee_type`` is not the TEE the guest's
  device nodes show (``/dev/sev-guest`` for ``sev-snp``, ``/dev/tdx_guest`` for ``tdx``; the
  ``CHUTES_TEE_TYPE`` override of ``chutes_guest_services.providers.base.detect_tee_type`` is never read), or
  when the TD's CPU count is not the chosen row's ``vcpus`` (``check_platform``). The chosen
  row's ``SHAPES_V4`` class decides the agent's controller (``chutes_sandbox.dispatch``): the
  single-use ``SandboxStarter`` on an isolated shape, the ``MemberStarter`` on a shared one.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from chutes_sandbox_common import sandbox_egress_plan as plans
from chutes_sandbox_common import sandbox_session as ss
from cryptography import x509

from .errors import ReadbackMismatch, ResourcesFailed, SessionFailed

MIRROR_FILE = "mirror.json"
PLATFORM_FILE = "platform-endpoints.json"
UPSTREAMS_FILE = "dns-upstreams.json"
CA_BUNDLE_FILE = "ca-bundle.pem"
CLIENT_CERT_FILE = "sandbox-api-client.crt"
MANIFEST_FILE = "egress-manifest.json"
API_ENDPOINT_FILE = "api-endpoint.json"
PLATFORM_SHAPES_FILE = "platform-shapes.json"
PLATFORM_SHAPE_KEYS = ("machine_type", "provider", "tee_type", "vcpus")
# At most this many shapes per image (SHAPES_V4 has two per TEE; a future shape adds a row).
MAX_PLATFORM_SHAPES = 8
# The guest device node that names each TEE (chutes_guest_services.providers.base DEV_SEV_GUEST, DEV_TDX_GUEST).
TEE_DEVICE_NODES = {"sev-snp": "/dev/sev-guest", "tdx": "/dev/tdx_guest"}


@dataclass(frozen=True)
class MeasuredConfig:
    mirror: dict
    platform: dict
    platform_endpoints_sha256: str
    dns_upstreams: list
    ca_bundle_path: Path
    ca_bundle_sha256: str
    client_certificate: x509.Certificate
    client_spki_sha256: str
    egress_service_sha256: str
    mirror_ca_sha256: str
    api_endpoint: dict
    # The image's member shapes (platform-shapes.json), every row of one TEE.
    shapes: tuple

    def shape_for(self, cpus: int) -> dict:
        """The member shape for a TD with ``cpus`` CPUs (``select_shape``)."""
        return select_shape(self.shapes, cpus)

    @property
    def mirror_host(self) -> str:
        """The mirror endpoint's IPv4 address (``load_measured`` checked its form)."""
        return self.mirror["endpoint"].rsplit(":", 1)[0]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_json(path: Path) -> Any:
    data = path.read_bytes()
    value = json.loads(data)
    if ss.canonical(value) != data:
        raise SessionFailed(f"{path} is not canonical JSON")
    return value


def validate_upstreams(value: Any) -> list:
    if not isinstance(value, list) or not 1 <= len(value) <= 4:
        raise SessionFailed("dns-upstreams.json holds 1 to 4 resolvers")
    for item in value:
        if not isinstance(item, dict) or set(item) != {
            "address",
            "port",
            "server_name",
        }:
            raise SessionFailed("a DNS upstream is {address, port, server_name}")
        if not plans.address_is_public(item["address"], {"cidrs": [], "names": []}):
            raise SessionFailed("a DNS upstream address is not public")
        if item["port"] != 853 or not plans.is_hostname(item["server_name"]):
            raise SessionFailed("a DNS upstream is DoT on 853 with a server name")
    return value


def mirror_ok(endpoint: Any) -> None:
    """``<IPv4 address>:<port>``: the agent routes to the address (no DNS in the guest)."""
    address, _, port = (
        endpoint.rpartition(":") if isinstance(endpoint, str) else ("", "", "")
    )
    try:
        ipaddress.IPv4Address(address)
    except ValueError as exc:
        raise SessionFailed("mirror.json's endpoint is IPV4ADDRESS:PORT") from exc
    if not port.isdigit() or port != str(int(port)) or not 1 <= int(port) <= 65535:
        raise SessionFailed("mirror.json's endpoint port is 1..65535")


def validate_platform_shape(value: Any) -> dict:
    """One row of ``platform-shapes.json``: closed ``{machine_type, provider, tee_type, vcpus}``,
    provider ``gcp``, a row of ``ss.SHAPES_V4`` with that row's ``vcpus``; else SessionFailed.
    """
    if not isinstance(value, dict) or set(value) != set(PLATFORM_SHAPE_KEYS):
        raise SessionFailed(
            "a platform-shapes.json row is not {machine_type, provider, tee_type, vcpus}"
        )
    shape = (value["tee_type"], value["machine_type"])
    if (
        value["provider"] != "gcp"
        or not all(isinstance(item, str) for item in shape)
        or shape not in ss.SHAPES_V4
        or type(value["vcpus"]) is not int
        or value["vcpus"] != ss.SHAPES_V4[shape]["vcpus"]
    ):
        raise SessionFailed(f"platform-shapes.json names no member shape: {value}")
    return dict(value)


def validate_platform_shapes(value: Any) -> tuple:
    """``platform-shapes.json``: a list of 1..8 distinct member shapes (``validate_platform_shape``)
    of one TEE, ascending by ``vcpus`` then machine type; else SessionFailed."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_PLATFORM_SHAPES:
        raise SessionFailed(
            f"platform-shapes.json lists 1 to {MAX_PLATFORM_SHAPES} member shapes"
        )
    rows = tuple(validate_platform_shape(item) for item in value)
    if len({row["tee_type"] for row in rows}) != 1:
        raise SessionFailed("platform-shapes.json names the shapes of one TEE")
    keys = [(row["vcpus"], row["machine_type"]) for row in rows]
    if keys != sorted(set(keys)):
        raise SessionFailed(
            "platform-shapes.json lists each shape once, ascending by vcpus then machine type"
        )
    return rows


def select_shape(shapes: Any, cpus: int) -> dict:
    """The row of ``shapes`` whose ``vcpus`` is the TD's CPU count; ResourcesFailed when no row,
    or more than one, names that count (the image cannot tell which shape it booted as).
    """
    rows = [dict(row) for row in shapes if row["vcpus"] == cpus]
    if len(rows) != 1:
        counts = sorted(row["vcpus"] for row in shapes)
        raise ResourcesFailed(
            f"the TD exposes {cpus} CPUs; platform-shapes.json names {len(rows)} shapes for "
            f"that count (its rows' vCPUs: {counts})"
        )
    return rows[0]


def shape_class(shape: dict) -> str:
    """The ``SHAPES_V4`` class of a validated platform-shapes.json row: ``isolated`` or
    ``shared_vm``."""
    return ss.SHAPES_V4[(shape["tee_type"], shape["machine_type"])]["class"]


def detect_tee(dev_root: Path) -> str:
    """The TEE of this guest from its device nodes alone (``dev_root`` is ``/dev``): ``sev-snp``
    when ``sev-guest`` exists, ``tdx`` when ``tdx_guest`` exists. The ``CHUTES_TEE_TYPE``
    environment override is never consulted. Neither node, or both: ReadbackMismatch."""
    present = [
        tee
        for tee, node in sorted(TEE_DEVICE_NODES.items())
        if os.path.lexists(dev_root / Path(node).relative_to("/dev"))
    ]
    if len(present) != 1:
        raise ReadbackMismatch(
            f"the guest's TEE device nodes do not name one TEE (found {present})"
        )
    return present[0]


def check_platform(shape: dict, *, dev_root: Path, cpus: int) -> str:
    """The measured shape against this TD: its ``tee_type`` is the TEE the device nodes show
    (else ReadbackMismatch) and the TD's CPU count is its ``vcpus`` (else ResourcesFailed).
    Returns the TEE."""
    tee = detect_tee(dev_root)
    if shape["tee_type"] != tee:
        raise ReadbackMismatch(
            f"platform-shapes.json names {shape['tee_type']}; the guest's devices name {tee}"
        )
    if cpus != shape["vcpus"]:
        raise ResourcesFailed(
            f"the TD exposes {cpus} CPUs; platform-shapes.json's row names {shape['vcpus']}"
        )
    return tee


def load_measured(etc_sandbox: Path, certs_d: Path) -> MeasuredConfig:
    try:
        mirror = json.loads((etc_sandbox / MIRROR_FILE).read_text("utf-8"))
        if (
            set(mirror) != {"endpoint", "repository_prefix"}
            or mirror["repository_prefix"] != "sandbox/"
        ):
            raise SessionFailed(
                "mirror.json is not {endpoint, repository_prefix: sandbox/}"
            )
        mirror_ok(mirror["endpoint"])
        platform = plans.validate_platform_endpoints(
            _canonical_json(etc_sandbox / PLATFORM_FILE)
        )
        upstreams = validate_upstreams(_canonical_json(etc_sandbox / UPSTREAMS_FILE))
        client = x509.load_pem_x509_certificate(
            (etc_sandbox / CLIENT_CERT_FILE).read_bytes()
        )
        _canonical_json(etc_sandbox / MANIFEST_FILE)
        try:
            api_endpoint = dict(
                ss.api_endpoint_ok(_canonical_json(etc_sandbox / API_ENDPOINT_FILE))
            )
        except ss.SessionError as exc:
            raise SessionFailed(
                f"api-endpoint.json is not {{address, port}}: {exc}"
            ) from exc
        shapes = validate_platform_shapes(
            _canonical_json(etc_sandbox / PLATFORM_SHAPES_FILE)
        )
        return MeasuredConfig(
            mirror=mirror,
            platform=platform,
            platform_endpoints_sha256=_sha256(etc_sandbox / PLATFORM_FILE),
            dns_upstreams=upstreams,
            ca_bundle_path=etc_sandbox / CA_BUNDLE_FILE,
            ca_bundle_sha256=_sha256(etc_sandbox / CA_BUNDLE_FILE),
            client_certificate=client,
            client_spki_sha256=ss.spki_sha256(client),
            egress_service_sha256=_sha256(etc_sandbox / MANIFEST_FILE),
            mirror_ca_sha256=_sha256(certs_d / mirror["endpoint"] / "ca.crt"),
            api_endpoint=api_endpoint,
            shapes=shapes,
        )
    except SessionFailed:
        raise
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise SessionFailed(
            f"the measured sandbox configuration is unreadable: {exc}"
        ) from exc
