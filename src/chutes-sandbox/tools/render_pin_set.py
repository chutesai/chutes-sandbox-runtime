#!/usr/bin/env python3
"""Render the published sandbox pin set ``pin-set.json``, schema ``chutes.sandbox-pin-set.v2``.

Run on the workstation after each TEE's release is registered and activated. Inputs: the trust file
the API loads (one GCP pin per member shape of each TEE rendered), and per TEE its release
provenance (the canonical document the release names) and the ``release_id`` ``POST /releases/``
returned; for SEV-SNP also the signed captures of the image, whose vTPM event log states the Secure
Boot setting; the release ``channel``; and the ``readyz`` trust-set fingerprint. The output (one
release per TEE, TDX first; one pin per shape, by vCPUs; then the variant releases, below)::

    {schema, channel, trust_set_fingerprint,
     releases: [{tee_type, release_id, image_sha256, provenance_sha256, pins: [pin]}, ...,
                {tee_type, release_id, image_sha256, provenance_sha256, pins: [pin],
                 sandbox_variant, platform_names}],
     statements: {<tee_type>: {firmware, identity}}}

A release carries no ``receipt_id``: the sandbox release statement
(``chutes.sandbox-release-statement.v1``) binds the pin set by its sha256 instead, so the pin set
names no receipt. A release input that still carries one is refused.

A sandbox variant's member release (the OpenShell variant's member image is its own release and
measurement names, listed beside its TEE's standard release) is rendered from its own release
inputs (``variant_releases``; ``--<tee>-<variant>-provenance`` and
``--<tee>-<variant>-release-id``), after every standard release, with ``sandbox_variant:
"<variant>"`` and ``platform_names`` (chutes-api ``pins.PinRelease``): the host names the variant's
image adds to the stack's platform endpoints and denies, read from the variant image's own table
(``VARIANT_DENIED_NAMES``: for OpenShell, ``chutes_sandbox.openshell.release.DENIED_NAMES``) and
rendered sorted. A release input may state them (``platform_names``); any other set is refused. A
standard release never carries the key. ``VARIANTS`` names each variant's TEEs (OpenShell: TDX
only). A variant release needs its TEE's standard release in the same pin set, a release id of its
own (a UUID no other release of the pin set has), an image of its own (no other release's
``image_sha256``), and pins only its TEE's isolated shape: a provenance row of a shared shape, or a
provenance that signs ``sandbox_oci_runtimes`` (the variant has no gVisor), is refused, so its pins
carry no ``lower_layers`` or ``oci_runtimes``; it takes no ``member_version``. The trust file's
pins of the TEE are split between the two releases by measurement name (a pin named by a row of the
variant's provenance is the variant's). Without a variant release input the output is as before,
byte for byte. The statements stay one per TEE.

    TDX pin:     {tee_type, measurement_name, pin_version, machine_type, vcpus, memory_mib,
                  values: {rtmr1, rtmr2, rtmr3},
                  firmware_policy: {acceptance, min_svn, reference_mrtd, rtmr0_template,
                                    rtmr0_alternatives},
                  identity: {rule: "gcp-tdx-mrowner-first-enrollment"}}
    SEV-SNP pin: {tee_type, measurement_name, pin_version, machine_type, vcpus, memory_mib,
                  values: {vtpm_pcrs: {4, 7, 8, 9}},
                  platform_policy: {processor_model, policy, expected_vmpl, min_tcb},
                  vtpm_security_flags: {2, 3, 4, 5}, secure_boot: true,
                  firmware_policy: {acceptance, min_svn, vcpus, reference_svn,
                                    reference_measurement},
                  identity: {rule: "gcp-ak-first-enrollment"}}

A pin of a shared shape (``SHARED_MACHINE_TYPES``: TDX ``c3-standard-8``, SEV-SNP
``n2d-standard-32``) also carries ``lower_layers``, the lower-layer mode its release provenance
signs (``sandbox_lower_layers.mode``, which the build measured from the image's own podman):
sandbox-api admits by it and refuses at claim a member whose signed ``member_open`` mode differs. A
release provenance without the block renders no shared pin; an isolated pin carries none.

The member v2 marker comes from the signed provenance. A shared pin carries ``oci_runtimes:
["gvisor", "runc"]`` (sorted; the runtimes its members can be claimed for) exactly when the release
provenance signs ``sandbox_oci_runtimes`` (exactly ``{"gvisor": entry}``, the entry exactly its
keys); a release that signs none renders no ``oci_runtimes``, so an old member v1 release can never
be rendered as v2. sandbox-api reads a shared pin that names ``oci_runtimes`` as a member v2
release's and refuses a member of the other version; ``chutes_sandbox_common``'s
``check_pin_oci_runtimes`` is its check of the list against the signed block. A release input may
state the member version the operator expects (``member_version``, 1 or 2;
``--<tee>-member-version``): the renderer refuses one that disagrees with the signed provenance (v2
asked for without the block, or the block present on a release rendered as v1) and one on a release
that renders no shared pin. An isolated pin never carries the key.

One release, one pin per shape: one image per TEE carries its isolated shape and its shared shape,
so a release's provenance has one row per shape and the trust file one pin (group) per row, as
render-tee-measurements.py writes them: each names the image's measurement names (the provenance's
rows) and holds the one hardware row of its own. A pin's shape (``SHAPES``) follows from its row:
the vCPU count and, for TDX, the disk topology the name carries (``...-8vcpu-pd1``:
``c3-standard-8`` with its data disk); SEV-SNP's by the vCPU count, whose launch measurement is
Google's firmware for that count (``firmware_policy.vcpus``).

Every pin value is the trust file's exact value, and must equal the release provenance's row of the
pin's measurement name (the values chutes-api compares). ``platform_policy`` is the signed row's
``snp_platform_policy`` (an SEV-SNP pin whose row lacks it is refused). A TDX pin's RTMR0 template
is its shape's platform profile (``tdx-c3-standard-4``; ``tdx-c3-standard-8-pd1``), and
``rtmr0_alternatives`` is required and must hold that profile's ``acpi3`` variant
(``tdx-c3-standard-4-acpi3``; ``tdx-c3-standard-8-acpi3-pd1``), which every current sandbox host
presents. ``secure_boot`` is read from each SEV-SNP pin's own captures' PCR7 replay, on its own
machine type: the log replays to the pin's PCR7 and its one ``SecureBoot`` variable event is
``0x01`` (Secure Boot stays on). A per-member MROWNER or AK never enters the file. The trust file
holds exactly the rendered TEEs' pins, one per row of each release provenance.

Usage::

    render_pin_set.py --pins PINS.yaml --channel vms-sbx --trust-set-fingerprint HEX \\
        [--tdx-provenance PROV.json --tdx-release-id ID] \\
        [--sev-snp-provenance PROV.json --sev-snp-release-id ID \\
         --sev-snp-capture EVIDENCE.json [--sev-snp-capture ...]] \\
        [--tdx-openshell-provenance PROV.json --tdx-openshell-release-id ID] \\
        [--ccel-parser tdx-ccel.py] \\
        --out pin-set.json
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import importlib.util
import json
import re
import struct
import sys
import uuid
from pathlib import Path
from typing import Any, Mapping

PIN_SET_SCHEMA = "chutes.sandbox-pin-set.v2"
TEE_TYPES = ("tdx", "sev-snp")
# The per-TEE release inputs of ``render_pin_set``, a closed set: no ``receipt_id`` (the release
# statement binds the pin set by its sha256).
RELEASE_INPUTS = ("release_id", "provenance", "provenance_sha256", "captures")
# The optional release input: the member version the operator expects (checked, never trusted).
MEMBER_VERSION_INPUT = "member_version"
MEMBER_VERSIONS = (1, 2)
# The release stream of the sandbox members.
CHANNELS = ("vms-sbx",)
# The sandbox variants other than ``standard`` and the TEEs each may have a release of
# (chutes-api ``pins.VARIANT_TEE_TYPES``: the OpenShell variant is TDX only), and the key a
# variant release carries.
VARIANTS = {"openshell": ("tdx",)}
VARIANT_KEY = "sandbox_variant"
# A variant release's rendered key: the platform endpoint names its image adds and denies, exactly
# the ``DENIED_NAMES`` of the variant image's release module (a repository path, standard library
# only). A release input may state them (an optional ``platform_names``); another set is refused.
PLATFORM_NAMES_KEY = "platform_names"
VARIANT_DENIED_NAMES = {
    "openshell": Path("src", "chutes-sandbox", "chutes_sandbox", "openshell", "release.py"),
}
# The member shapes of each TEE (the shared module's SHAPES_V4 and chutes-api's
# pins.MACHINE_SHAPES): machine type -> vCPUs, memory and the disk topology a TDX measurement name
# carries (None: the boot disk alone; ``pd1``: the shared shape's data disk attached at create).
# The isolated 4-vCPU shapes and the shared ones; a future shape adds a row.
SHAPES = {
    "tdx": {
        "c3-standard-4": {"vcpus": 4, "memory_mib": 16384, "topology": None},
        "c3-standard-8": {"vcpus": 8, "memory_mib": 32768, "topology": "pd1"},
    },
    "sev-snp": {
        "n2d-standard-4": {"vcpus": 4, "memory_mib": 16384, "topology": None},
        "n2d-standard-32": {"vcpus": 32, "memory_mib": 131072, "topology": None},
    },
}
TDX_TOPOLOGIES = ("pd1",)
# The shared shapes (chutes-api ``shapes.SHARED_MACHINE_TYPES``), whose pins carry the release's
# lower-layer mode, and the block of the release provenance it comes from.
SHARED_MACHINE_TYPES = {"tdx": ("c3-standard-8",), "sev-snp": ("n2d-standard-32",)}
LOWER_LAYERS_KEY = "sandbox_lower_layers"
LOWER_LAYERS_BLOCK_KEYS = ("mode", "podman_version", "supports_shifting")
LOWER_LAYER_MODES = ("idmapped_shared", "per_slot_copy")
# The release provenance's gVisor block and the runtimes a shared pin then names (the shared
# module's OCI_RUNTIMES, sorted; tests/unit/sandbox/test_gvisor_tooling.py holds them equal).
OCI_RUNTIMES_KEY = "sandbox_oci_runtimes"
OCI_RUNTIMES = ("gvisor", "runc")
OCI_RUNTIME_ENTRY_KEYS = (
    "binaries",
    "config_sha256",
    "exec_wrapper_sha256",
    "files_helper_sha256",
    "release",
    "seccomp_oci_sha256",
    "seccomp_profile_sha256",
    "tarball_sha256",
)
# Every current sandbox TDX host serves the acpi3 tables, so a sandbox TDX pin carries
# its profile's acpi3 variant's template among its alternatives.
REQUIRED_TDX_ACPI_VARIANT = "acpi3"
IDENTITY_RULES = {
    "tdx": "gcp-tdx-mrowner-first-enrollment",
    "sev-snp": "gcp-ak-first-enrollment",
}
FIRMWARE_STATEMENT = (
    "RTMR1–3 equal the published pin; MRTD and RTMR0 are checked against Google's endorsed "
    "firmware under the pin's firmware policy."
)
# SL-11's TDX identity statement (pin set v12 on; earlier pin sets carry the earlier text, which
# chutes-api and the client keep accepting for them).
TD_IDENTITY_STATEMENT = (
    "MRCONFIGID and MROWNERCONFIG are zero; MROWNER is non-zero and equals the value bound to the "
    "machine at its first verified enrollment."
)
# The SEV-SNP firmware statement, verbatim as published.
SNP_FIRMWARE_STATEMENT = (
    "PCR4, 7, 8 and 9 equal the published pin; the launch measurement is checked against "
    "Google's endorsed firmware for the pin's vCPU count under its firmware policy, and PCR0 "
    "against that firmware's version."
)
SNP_IDENTITY_STATEMENT = (
    "The vTPM quote is signed by Google's attestation key for this instance (project, zone and "
    "instance id), and that key is the one bound to the machine at its first verified "
    "enrollment. Image identity on SEV-SNP is Google-rooted (the GCE vTPM); the AMD report roots "
    "the confidential VM and Google's firmware. Timestamps on N2D (AMD Milan) come from a guest "
    "clock without a protected TSC."
)
STATEMENTS = {
    "tdx": {"firmware": FIRMWARE_STATEMENT, "identity": TD_IDENTITY_STATEMENT},
    "sev-snp": {"firmware": SNP_FIRMWARE_STATEMENT, "identity": SNP_IDENTITY_STATEMENT},
}
SNP_PROCESSOR_MODELS = ("Milan", "Genoa")
SNP_MIN_TCB_KEYS = ("bootloader", "tee", "snp", "microcode")
SNP_PCRS = ("4", "7", "8", "9")
SNP_SECURITY_FLAGS = ("2", "3", "4", "5")
EV_EFI_VARIABLE_DRIVER_CONFIG = 0x80000001
EFI_GLOBAL_VARIABLE = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")
_MEASUREMENT = re.compile(r"[0-9A-F]{96}")
_PCR = re.compile(r"[0-9A-F]{64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_RELEASE_ID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_REPO = Path(__file__).resolve().parents[3]


class PinSetError(ValueError):
    """The trust file or the release inputs cannot render a v2 pin set."""


# The TCG event-log parser is chutes-vm-images' guest-tools/scripts/tdx-ccel.py (standard
# library only). By default it is the one of the chutes-vm-images checkout that holds this
# repository as the submodule external/chutes-sandbox-runtime (two directories above this
# repository's root); --ccel-parser names another.
DEFAULT_CCEL_PARSER = _REPO.parent.parent / "guest-tools" / "scripts" / "tdx-ccel.py"
_ccel_parser: Path | None = None


def ccel_parser_path(path: Path | None = None) -> Path:
    """The event-log parser: ``path``, else the one ``--ccel-parser`` named, else
    ``DEFAULT_CCEL_PARSER``. One that is not a file is refused."""
    chosen = Path(path or _ccel_parser or DEFAULT_CCEL_PARSER)
    if not chosen.is_file():
        raise PinSetError(
            f"the TCG event-log parser {chosen} is not a file: run this tool from the"
            " chutes-vm-images checkout that holds this repository as"
            " external/chutes-sandbox-runtime, or name chutes-vm-images'"
            " guest-tools/scripts/tdx-ccel.py with --ccel-parser"
        )
    return chosen


# The parser's functions and constant render_pin_set uses.
CCEL_PARSER_FUNCTIONS = ("parse_event_log", "replay_sha256_pcrs")
CCEL_PARSER_CONSTANTS = ("TPM_ALG_SHA256",)


def _tdx_ccel():
    """The TCG event-log parser (``ccel_parser_path``), loaded once and checked: a file that does
    not load (unreadable, or not Python) or lacks ``CCEL_PARSER_FUNCTIONS`` or
    ``CCEL_PARSER_CONSTANTS`` is refused."""
    name = "_render_pin_set_tdx_ccel"
    if name not in sys.modules:
        path = ccel_parser_path()
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise PinSetError(f"cannot load the TCG event-log parser {path} (--ccel-parser)")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            del sys.modules[name]
            raise PinSetError(
                f"the TCG event-log parser {path} does not load ({type(exc).__name__}): name"
                " chutes-vm-images' guest-tools/scripts/tdx-ccel.py with --ccel-parser"
            ) from exc
        missing = [
            function
            for function in CCEL_PARSER_FUNCTIONS
            if not callable(getattr(module, function, None))
        ] + [constant for constant in CCEL_PARSER_CONSTANTS if not hasattr(module, constant)]
        if missing:
            del sys.modules[name]
            raise PinSetError(
                f"the TCG event-log parser {path} has no {', '.join(missing)}: name"
                " chutes-vm-images' guest-tools/scripts/tdx-ccel.py with --ccel-parser"
            )
    return sys.modules[name]


def _measurement(entry: Mapping[str, Any], name: str) -> str:
    value = entry.get(name)
    if not isinstance(value, str) or not _MEASUREMENT.fullmatch(value):
        raise PinSetError(
            f"pin field {name} is not a 96-character uppercase hex measurement"
        )
    return value


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _policy_int(value: Any) -> int:
    """An SEV-SNP guest policy as the trust file writes it (``0x…``) or as an integer."""
    if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,16}", value):
        return int(value, 16)
    if _int(value) and value >= 0:
        return value
    raise PinSetError("the SEV-SNP pin's policy is not an integer")


def _platform_policy(value: Any, where: str) -> dict:
    """The signed ``platform_policy``: ``{processor_model, policy, expected_vmpl, min_tcb}``."""
    if not isinstance(value, Mapping) or set(value) != {
        "processor_model",
        "policy",
        "expected_vmpl",
        "min_tcb",
    }:
        raise PinSetError(f"{where} is not a platform policy")
    min_tcb = value["min_tcb"]
    if (
        value["processor_model"] not in SNP_PROCESSOR_MODELS
        or not _int(value["policy"])
        or not 0 <= value["policy"] < 2**64
        or value["policy"] & (1 << 19)
        or not _int(value["expected_vmpl"])
        or value["expected_vmpl"] not in range(4)
        or not isinstance(min_tcb, Mapping)
        or set(min_tcb) != set(SNP_MIN_TCB_KEYS)
        or any(
            not _int(min_tcb[key]) or not 0 <= min_tcb[key] <= 255 for key in min_tcb
        )
    ):
        raise PinSetError(f"{where} is not a valid platform policy")
    return {
        "processor_model": value["processor_model"],
        "policy": value["policy"],
        "expected_vmpl": value["expected_vmpl"],
        "min_tcb": {key: min_tcb[key] for key in SNP_MIN_TCB_KEYS},
    }


def tdx_profile_id(machine_type: str) -> str:
    """A TDX shape's platform profile: ``tdx-<machine type>``, with ``-<topology>`` for a shape
    that boots with its data disk (``tdx-c3-standard-8-pd1``)."""
    topology = SHAPES["tdx"][machine_type]["topology"]
    return f"tdx-{machine_type}" + (f"-{topology}" if topology else "")


def required_tdx_alternative(machine_type: str) -> str:
    """The ACPI variant every current sandbox TDX host presents, of the shape's profile
    (``tdx-c3-standard-4-acpi3``; ``tdx-c3-standard-8-acpi3-pd1``: the topology stays last).
    """
    topology = SHAPES["tdx"][machine_type]["topology"]
    return f"tdx-{machine_type}-{REQUIRED_TDX_ACPI_VARIANT}" + (
        f"-{topology}" if topology else ""
    )


def _name_topology(tee: str, name: str) -> str | None:
    """The disk topology a GCP TDX measurement name carries (``...-8vcpu-pd1``: ``pd1``)."""
    if tee != "tdx":
        return None
    return next(
        (topology for topology in TDX_TOPOLOGIES if name.endswith("-" + topology)), None
    )


def shape_of_row(tee: str, row: Mapping[str, Any]) -> str:
    """The machine type of a release provenance row: the TEE's shape with the row's vCPU count
    and, for TDX, the disk topology its name carries. A row that is no member shape is refused.
    """
    name, vcpus = row.get("name"), row.get("vcpus")
    topology = _name_topology(tee, name) if isinstance(name, str) else None
    matches = [
        machine_type
        for machine_type, shape in SHAPES[tee].items()
        if _int(vcpus) and shape["vcpus"] == vcpus and shape["topology"] == topology
    ]
    if len(matches) != 1:
        raise PinSetError(
            f"the {tee} release provenance's row {name} ({vcpus} vCPUs"
            + (f", topology {topology}" if topology else "")
            + ") is not the sandbox shape of any member"
        )
    return matches[0]


def _pin_entries(pins: Mapping[str, Any], tees: list[str]) -> dict[str, list[dict]]:
    """The trust file's GCP pins per rendered TEE (one per shape: each entry holds one hardware row,
    whose name is the pin's measurement name). Every entry is of a rendered TEE, and every
    rendered TEE has one; ``_release_entries`` binds them to the release provenance's rows.
    """
    measurements = pins.get("measurements") if isinstance(pins, Mapping) else None
    if not isinstance(measurements, list) or not measurements:
        raise PinSetError(
            "the sandbox trust file holds one pin per shape of each rendered TEE "
            f"({', '.join(tees)})"
        )
    revoked = pins.get("revoked_measurements") or []
    entries: dict[str, list[dict]] = {tee: [] for tee in tees}
    for entry in measurements:
        tee = entry.get("tee_type") if isinstance(entry, Mapping) else None
        if tee not in tees:
            raise PinSetError(
                "the trust file's pins are not one per rendered TEE and shape: a pin of "
                f"{tee!r}"
            )
        if entry.get("provider") != "gcp":
            raise PinSetError("a sandbox pin is a GCP pin")
        if entry.get("debug") is not False or entry.get("rc") is not False:
            raise PinSetError("a sandbox pin is neither debug nor rc")
        names = entry.get("image_measurement_names")
        if (
            not isinstance(names, list)
            or not names
            or any(not isinstance(name, str) for name in names)
            or len(set(names)) != len(names)
        ):
            raise PinSetError(
                "a sandbox pin names its image's measurement names, each once"
            )
        hardware = entry.get("hardware")
        if (
            not isinstance(hardware, list)
            or len(hardware) != 1
            or not isinstance(hardware[0], Mapping)
            or hardware[0].get("name") not in names
        ):
            raise PinSetError(
                "a sandbox pin holds exactly one hardware row, of one of its image's "
                "measurement names"
            )
        if hardware[0]["name"] in revoked:
            raise PinSetError(f"{hardware[0]['name']} is revoked")
        if not isinstance(entry.get("version"), str) or not entry["version"]:
            raise PinSetError("the pin has no version")
        if not isinstance(entry.get("image_sha256"), str) or not _HEX64.fullmatch(
            entry["image_sha256"]
        ):
            raise PinSetError("the pin's image_sha256 is 64 lowercase hex")
        entries[tee].append(entry)
    missing = [tee for tee in tees if not entries[tee]]
    if missing:
        raise PinSetError(
            "the sandbox trust file holds one pin per shape of each rendered TEE: none of "
            f"{', '.join(missing)}"
        )
    return entries


def _pin_name(entry: Mapping[str, Any]) -> str:
    return entry["hardware"][0]["name"]


def _release_rows(provenance: Mapping[str, Any], tee: str) -> list[dict]:
    """The release provenance's rows (one per shape, by vCPUs) of a GCP provenance of ``tee``."""
    if (
        not isinstance(provenance, Mapping)
        or provenance.get("provider") != "gcp"
        or provenance.get("tee_type") != tee
    ):
        raise PinSetError(f"the {tee} release provenance is not a GCP {tee} provenance")
    rows = provenance.get("measurements")
    if (
        not isinstance(rows, list)
        or not rows
        or any(
            not isinstance(row, Mapping)
            or not isinstance(row.get("name"), str)
            or not isinstance(row.get("values"), Mapping)
            for row in rows
        )
    ):
        raise PinSetError(f"the {tee} release provenance carries no measurement rows")
    names = [row["name"] for row in rows]
    if len(set(names)) != len(names):
        raise PinSetError(f"the {tee} release provenance names a row twice")
    return [dict(row) for row in rows]


def _release_entries(
    provenance: Mapping[str, Any],
    entries: list[dict],
    tee: str,
    label: str | None = None,
) -> list[tuple[dict, dict]]:
    """``(trust entry, provenance row)`` per row of the release provenance, in its order: one pin
    per row, on the provenance's image, each naming the provenance's rows as its image's
    measurement names (as render-tee-measurements.py writes the groups). ``label`` names the
    release in the refusals (a variant release's ``tdx openshell``; default the TEE)."""
    rows = _release_rows(provenance, tee)
    tee = label or tee
    names = [row["name"] for row in rows]
    image = provenance.get("image")
    by_name: dict[str, dict] = {}
    for entry in entries:
        if (
            not isinstance(image, Mapping)
            or image.get("sha256") != entry["image_sha256"]
        ):
            raise PinSetError(f"the {tee} pin's image is not its release provenance's")
        name = _pin_name(entry)
        if name not in names:
            raise PinSetError(f"the {tee} release provenance has no row {name}")
        if name in by_name:
            raise PinSetError(
                f"the trust file holds one pin per rendered TEE and shape; {name} twice"
            )
        if entry["image_measurement_names"] != names:
            raise PinSetError(
                f"the {tee} pin {name} names other measurements than its release provenance's "
                f"rows {names}"
            )
        by_name[name] = entry
    missing = [name for name in names if name not in by_name]
    if missing:
        raise PinSetError(
            f"the trust file holds no pin of the {tee} release provenance's row "
            f"{', '.join(missing)} (one pin per shape)"
        )
    return [(by_name[row["name"]], row) for row in rows]


def _tdx_pin(entry: Mapping[str, Any], row: Mapping[str, Any]) -> dict:
    machine_type = shape_of_row("tdx", row)
    profile_id = tdx_profile_id(machine_type)
    required = required_tdx_alternative(machine_type)
    topology = SHAPES["tdx"][machine_type]["topology"]
    firmware = entry.get("gcp_firmware")
    if (
        not isinstance(firmware, Mapping)
        or set(firmware) != {"acceptance", "min_svn"}
        or firmware["acceptance"] != "endorsed"
    ):
        raise PinSetError(
            "the TDX pin lacks an endorsed gcp_firmware {acceptance, min_svn}"
        )
    template = entry.get("gcp_rtmr0_template")
    if not isinstance(template, Mapping) or template.get("profile_id") != profile_id:
        raise PinSetError(f"the TDX pin's RTMR0 template is not {profile_id}'s")
    alternatives = entry.get("gcp_rtmr0_alternatives")
    if (
        not isinstance(alternatives, list)
        or not 1 <= len(alternatives) <= 8
        or any(not isinstance(item, Mapping) for item in alternatives)
    ):
        raise PinSetError("the TDX pin carries no RTMR0 alternatives (1..8 templates)")
    profiles = [item.get("profile_id") for item in alternatives]
    variant = re.compile(
        rf"{re.escape(f'tdx-{machine_type}')}-acpi[0-9]{{1,3}}"
        + (re.escape(f"-{topology}") if topology else "")
    )
    if len(set(profiles)) != len(profiles) or any(
        not isinstance(profile, str) or not variant.fullmatch(profile)
        for profile in profiles
    ):
        raise PinSetError(
            f"each RTMR0 alternative is an ACPI variant of {profile_id}, once"
        )
    if required not in profiles:
        raise PinSetError(
            f"the TDX pin's alternatives lack {required}, which every current "
            "sandbox host presents"
        )
    values = row["values"]
    runtime = values.get("runtime_rtmrs") or {}
    signed = {
        "mrtd": values.get("mrtd"),
        "rtmr1": runtime.get("RTMR1"),
        "rtmr2": runtime.get("RTMR2"),
        "runtime_rtmr3": runtime.get("RTMR3"),
        "gcp_firmware": values.get("gcp_firmware"),
        "gcp_rtmr0_template": values.get("gcp_rtmr0_template"),
        "gcp_rtmr0_alternatives": values.get("gcp_rtmr0_alternatives"),
    }
    differing = sorted(key for key, value in signed.items() if entry.get(key) != value)
    if differing:
        raise PinSetError(
            f"the TDX pin differs from its release provenance's row in {differing}"
        )
    shape = SHAPES["tdx"][machine_type]
    return {
        "tee_type": "tdx",
        "measurement_name": _pin_name(entry),
        "pin_version": entry["version"],
        "machine_type": machine_type,
        "vcpus": shape["vcpus"],
        "memory_mib": shape["memory_mib"],
        "values": {
            "rtmr1": _measurement(entry, "rtmr1"),
            "rtmr2": _measurement(entry, "rtmr2"),
            "rtmr3": _measurement(entry, "runtime_rtmr3"),
        },
        "firmware_policy": {
            "acceptance": firmware["acceptance"],
            "min_svn": firmware["min_svn"],
            "reference_mrtd": _measurement(entry, "mrtd"),
            "rtmr0_template": dict(template),
            "rtmr0_alternatives": [dict(item) for item in alternatives],
        },
        "identity": {"rule": IDENTITY_RULES["tdx"]},
    }


def _path(document: Any, *keys: str) -> Any:
    """``document[k1][k2]...``, or None where a level is missing or not a mapping."""
    for key in keys:
        if not isinstance(document, Mapping):
            return None
        document = document.get(key)
    return document


def _uefi_variable(data: bytes) -> tuple[uuid.UUID, str, bytes] | None:
    """``UEFI_VARIABLE_DATA``: (vendor GUID, name, value), or None for another layout."""
    if len(data) < 32:
        return None
    guid = uuid.UUID(bytes_le=data[:16])
    name_chars, value_size = struct.unpack_from("<QQ", data, 16)
    end = 32 + 2 * name_chars
    if end + value_size != len(data):
        return None
    try:
        name = data[32:end].decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    return guid, name, data[end:]


def secure_boot_from_capture(
    capture: Mapping[str, Any],
    *,
    pcr7: str,
    image_sha256: str,
    name: str,
    machine_type: str,
) -> bool:
    """The Secure Boot setting a GCP SEV-SNP capture's vTPM log states: the capture is of the pin
    ``name`` on the pin's machine type, the log replays to the quoted PCR7, which is the pin's, and
    its one ``SecureBoot`` variable event (EFI global variable, its SHA-256 digest the event
    data's) holds one byte."""
    if (
        not isinstance(capture, Mapping)
        or capture.get("kind") != "chutes.tee-capture-evidence"
        or capture.get("provider") != "gcp"
        or capture.get("tee_type") != "sev-snp"
        or capture.get("image_sha256") != image_sha256
        or not isinstance(capture.get("measurement"), Mapping)
        or capture["measurement"].get("name") != name
    ):
        raise PinSetError(f"a SEV-SNP capture is not of {name} on this image")
    ran_on = _path(capture, "verification", "gcp_instance", "machine_type")
    if ran_on != machine_type:
        raise PinSetError(
            f"a SEV-SNP capture ran on {ran_on!r}, not the sandbox shape {machine_type}"
        )
    quote = _path(capture, "capture", "raw", "vtpm_quote")
    if not isinstance(quote, Mapping) or not isinstance(quote.get("pcrs"), Mapping):
        raise PinSetError("a SEV-SNP capture carries no vTPM quote")
    try:
        log = base64.b64decode(quote.get("event_log") or "", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PinSetError("the capture's vTPM event log is not base64") from exc
    if hashlib.sha256(log).hexdigest() != quote.get("event_log_sha256"):
        raise PinSetError("the capture's vTPM event log is not its event_log_sha256")
    ccel = _tdx_ccel()
    try:
        events = ccel.parse_event_log(log)
        replayed = ccel.replay_sha256_pcrs(events)
    except ValueError as exc:
        raise PinSetError(
            f"the capture's vTPM event log does not parse: {exc}"
        ) from exc
    quoted = str(quote["pcrs"].get("7", "")).upper()
    if replayed.get("7") != quoted or quoted != pcr7:
        raise PinSetError(
            "the capture's PCR7 replay is not its quoted PCR7 and the pin's"
        )
    settings = []
    for event in events:
        if event.mr_index != 7 or event.event_type != EV_EFI_VARIABLE_DRIVER_CONFIG:
            continue
        variable = _uefi_variable(event.data)
        if variable is None or variable[:2] != (EFI_GLOBAL_VARIABLE, "SecureBoot"):
            continue
        if (
            event.digests.get(ccel.TPM_ALG_SHA256)
            != hashlib.sha256(event.data).digest()
        ):
            raise PinSetError("the SecureBoot event's digest is not its data's")
        settings.append(variable[2])
    if len(settings) != 1 or len(settings[0]) != 1:
        raise PinSetError("the PCR7 log carries no single one-byte SecureBoot event")
    return settings[0] == b"\x01"


def _snp_pin(entry: Mapping[str, Any], row: Mapping[str, Any], captures: list) -> dict:
    """The SEV-SNP pin of ``row``'s shape; ``captures`` are the release's captures of this pin
    (its measurement name), at least one, each on the pin's machine type."""
    machine_type = shape_of_row("sev-snp", row)
    firmware = entry.get("gcp_firmware")
    if (
        not isinstance(firmware, Mapping)
        or set(firmware) != {"acceptance", "min_svn", "vcpus", "reference_svn"}
        or firmware["acceptance"] != "endorsed"
    ):
        raise PinSetError(
            "the SEV-SNP pin lacks an endorsed gcp_firmware "
            "{acceptance, min_svn, vcpus, reference_svn}"
        )
    shape = SHAPES["sev-snp"][machine_type]
    if firmware["vcpus"] != shape["vcpus"] or row.get("vcpus") != shape["vcpus"]:
        raise PinSetError(
            f"the SEV-SNP pin's vCPU count is not the sandbox shape's ({machine_type}: "
            f"{shape['vcpus']} vCPUs)"
        )
    pcrs = entry.get("vtpm_pcrs")
    if (
        not isinstance(pcrs, Mapping)
        or set(pcrs) != set(SNP_PCRS)
        or any(
            not isinstance(pcrs[key], str) or not _PCR.fullmatch(pcrs[key])
            for key in pcrs
        )
    ):
        raise PinSetError("the SEV-SNP pin's vtpm_pcrs are not PCR4, 7, 8 and 9")
    flags = entry.get("vtpm_security_flags")
    if (
        not isinstance(flags, Mapping)
        or set(flags) != set(SNP_SECURITY_FLAGS)
        or any(not isinstance(flags[key], bool) for key in flags)
    ):
        raise PinSetError("the SEV-SNP pin's vtpm_security_flags are not tags 2-5")
    (hardware,) = entry["hardware"]
    reference = _measurement(hardware, "measurement")
    platform = _platform_policy(
        {
            "processor_model": entry.get("processor_model"),
            "policy": _policy_int(entry.get("policy")),
            "expected_vmpl": entry.get("expected_vmpl"),
            "min_tcb": entry.get("min_tcb"),
        },
        "the SEV-SNP pin's platform values",
    )
    values = row["values"]
    if "snp_platform_policy" not in values:
        raise PinSetError(
            "the SEV-SNP release provenance's row does not sign snp_platform_policy"
        )
    signed = _platform_policy(
        values["snp_platform_policy"], "the signed snp_platform_policy"
    )
    if signed != platform:
        raise PinSetError(
            "the SEV-SNP pin's platform values are not its signed snp_platform_policy"
        )
    differing = sorted(
        key
        for key, (mine, theirs) in {
            "measurement": (reference, values.get("measurement")),
            "vtpm_pcrs": (dict(pcrs), values.get("vtpm_pcrs")),
            "vtpm_security_flags": (dict(flags), values.get("vtpm_security_flags")),
            "gcp_firmware": (dict(firmware), values.get("gcp_firmware")),
        }.items()
        if mine != theirs
    )
    if differing:
        raise PinSetError(
            f"the SEV-SNP pin differs from its release provenance's row in {differing}"
        )
    name = _pin_name(entry)
    if not captures:
        raise PinSetError(
            f"the SEV-SNP pin {name} needs its captures for the Secure Boot setting"
        )
    settings = {
        secure_boot_from_capture(
            capture,
            pcr7=pcrs["7"],
            image_sha256=entry["image_sha256"],
            name=name,
            machine_type=machine_type,
        )
        for capture in captures
    }
    if settings != {True}:
        raise PinSetError("the SEV-SNP captures do not show Secure Boot on")
    return {
        "tee_type": "sev-snp",
        "measurement_name": name,
        "pin_version": entry["version"],
        "machine_type": machine_type,
        "vcpus": shape["vcpus"],
        "memory_mib": shape["memory_mib"],
        "values": {"vtpm_pcrs": {key: pcrs[key] for key in SNP_PCRS}},
        "platform_policy": platform,
        "vtpm_security_flags": {key: flags[key] for key in SNP_SECURITY_FLAGS},
        "secure_boot": True,
        "firmware_policy": {
            "acceptance": firmware["acceptance"],
            "min_svn": firmware["min_svn"],
            "vcpus": firmware["vcpus"],
            "reference_svn": firmware["reference_svn"],
            "reference_measurement": reference,
        },
        "identity": {"rule": IDENTITY_RULES["sev-snp"]},
    }


def _captures_by_pin(tee: str, captures: list, names: list[str]) -> dict[str, list]:
    """A release's captures per pin (their measurement name). SEV-SNP: every capture is of one of
    the release's pins. TDX: the release takes none (its pins read no capture)."""
    if tee == "tdx":
        if captures:
            raise PinSetError("the tdx release takes no captures")
        return {name: [] for name in names}
    grouped: dict[str, list] = {name: [] for name in names}
    for capture in captures:
        name = _path(capture, "measurement", "name")
        if name not in grouped:
            raise PinSetError(
                f"a SEV-SNP capture is not of {', '.join(names)} on this image ({name!r})"
            )
        grouped[name].append(capture)
    return grouped


def release_lower_layers(provenance: Mapping[str, Any], tee: str) -> str:
    """The lower-layer mode a release provenance signs (``sandbox_lower_layers``: exactly its
    keys, the mode its ``supports_shifting`` answer gives), which the release's shared pins carry.
    """
    block = (
        provenance.get(LOWER_LAYERS_KEY) if isinstance(provenance, Mapping) else None
    )
    if not isinstance(block, Mapping) or sorted(block) != list(LOWER_LAYERS_BLOCK_KEYS):
        raise PinSetError(
            f"the {tee} release provenance signs no {LOWER_LAYERS_KEY} block "
            f"(exactly {list(LOWER_LAYERS_BLOCK_KEYS)}), which a shared pin carries"
        )
    mode = block["mode"]
    expected = (
        "idmapped_shared" if block["supports_shifting"] == "true" else "per_slot_copy"
    )
    if mode not in LOWER_LAYER_MODES or mode != expected:
        raise PinSetError(
            f"the {tee} release provenance's {LOWER_LAYERS_KEY} mode is not its "
            "supports_shifting answer's"
        )
    return mode


def release_oci_runtimes(provenance: Mapping[str, Any], tee: str) -> list | None:
    """The runtimes a release's shared pins name (the member v2 marker, from the signed
    provenance): ``["gvisor", "runc"]`` when its provenance signs ``sandbox_oci_runtimes``
    (exactly ``{"gvisor": entry}``, the entry exactly its keys), None when it signs none (its
    pins then name no ``oci_runtimes``: a member v1 release)."""
    if not isinstance(provenance, Mapping) or OCI_RUNTIMES_KEY not in provenance:
        return None
    block = provenance[OCI_RUNTIMES_KEY]
    if not isinstance(block, Mapping) or sorted(block) != ["gvisor"]:
        raise PinSetError(
            f"the {tee} release provenance's {OCI_RUNTIMES_KEY} is exactly {{gvisor: entry}}"
        )
    entry = block["gvisor"]
    if not isinstance(entry, Mapping) or sorted(entry) != list(OCI_RUNTIME_ENTRY_KEYS):
        raise PinSetError(
            f"the {tee} release provenance's gVisor entry is exactly "
            f"{list(OCI_RUNTIME_ENTRY_KEYS)}"
        )
    return list(OCI_RUNTIMES)


def check_member_version(
    release: Mapping[str, Any], runtimes: list | None, shared: bool, tee: str
) -> int:
    """The release's member version, from its signed provenance (2 with the gVisor block, else
    1), held to the ``member_version`` input when one is given: v2 asked for without the block,
    the block present on a release asked to render as v1, or a member version on a release
    that renders no shared pin is refused."""
    signed = 2 if runtimes is not None else 1
    if MEMBER_VERSION_INPUT not in release:
        return signed
    declared = release[MEMBER_VERSION_INPUT]
    if type(declared) is not int or declared not in MEMBER_VERSIONS:
        raise PinSetError(f"the {tee} release's member_version is 1 or 2")
    if not shared:
        raise PinSetError(
            f"the {tee} release renders no shared pin: a member version names a shared "
            "release"
        )
    if declared == 2 and signed == 1:
        raise PinSetError(
            f"the {tee} release asks for member v2, but its provenance signs no "
            f"{OCI_RUNTIMES_KEY} (the member v2 marker comes from the signed provenance)"
        )
    if declared == 1 and signed == 2:
        raise PinSetError(
            f"the {tee} release provenance signs {OCI_RUNTIMES_KEY}, a member v2 release's; "
            "its shared pin cannot be rendered as member v1"
        )
    return signed


def _variant_inputs(
    variant_releases: Mapping[str, Mapping[str, Any]] | None, tees: list[str]
) -> list[tuple[str, str, Mapping[str, Any]]]:
    """``(variant, tee, release inputs)`` of each variant release, in ``VARIANTS`` and TEE order:
    a known variant, a TEE it names, and that TEE's standard release rendered beside it.
    """
    if not variant_releases:
        return []
    if not isinstance(variant_releases, Mapping):
        raise PinSetError("the variant releases are {variant: {tee: release inputs}}")
    for variant, by_tee in variant_releases.items():
        if variant not in VARIANTS:
            raise PinSetError(
                f"{variant!r} is not a sandbox variant ({', '.join(VARIANTS)})"
            )
        if not isinstance(by_tee, Mapping):
            raise PinSetError(f"the {variant} releases are {{tee: release inputs}}")
        for tee in by_tee:
            if tee not in VARIANTS[variant]:
                raise PinSetError(
                    f"the {variant} variant has no {tee} release "
                    f"({', '.join(VARIANTS[variant])} only)"
                )
            if tee not in tees:
                raise PinSetError(
                    f"the {tee} {variant} release is listed beside its TEE's standard "
                    f"release: render the {tee} release too"
                )
    return [
        (variant, tee, variant_releases[variant][tee])
        for variant, variant_tees in VARIANTS.items()
        for tee in variant_tees
        if tee in (variant_releases.get(variant) or {})
    ]


def variant_platform_names(variant: str) -> list:
    """The platform endpoint names ``variant``'s image adds and denies: its release module's
    ``DENIED_NAMES`` (``VARIANT_DENIED_NAMES``), sorted."""
    name = f"_render_pin_set_{variant}_release"
    if name not in sys.modules:
        path = _REPO / VARIANT_DENIED_NAMES[variant]
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise PinSetError(f"cannot load the {variant} release module {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    names = sys.modules[name].DENIED_NAMES
    if (
        not names
        or not all(isinstance(n, str) and n for n in names)
        or len(set(names)) != len(names)
    ):
        raise PinSetError(f"the {variant} release module's DENIED_NAMES are not distinct names")
    return sorted(names)


def _platform_names(release: Mapping[str, Any], variant: str, label: str) -> list:
    """A variant release's ``platform_names``: ``variant_platform_names(variant)``; a release input
    that states them must state exactly that set (a list of distinct strings in any order)."""
    expected = variant_platform_names(variant)
    if PLATFORM_NAMES_KEY in release:
        names = release[PLATFORM_NAMES_KEY]
        if (
            not isinstance(names, (list, tuple))
            or not all(isinstance(name, str) for name in names)
            or len(set(names)) != len(names)
            or sorted(names) != expected
        ):
            raise PinSetError(
                f"the {label} release's platform_names are exactly the variant image's denied "
                f"names {expected}"
            )
    return expected


def _render_release(
    tee: str,
    release: Mapping[str, Any],
    entries: list[dict],
    *,
    variant: str | None = None,
) -> dict:
    """One release of the pin set from its inputs and the trust file's pins of it; ``variant``
    (a key of ``VARIANTS``) for a variant release, which pins only its TEE's isolated shape and
    has no gVisor runtime (module docstring)."""
    label = tee if variant is None else f"{tee} {variant}"
    required = set(RELEASE_INPUTS)
    allowed = required | (
        {MEMBER_VERSION_INPUT} if variant is None else {PLATFORM_NAMES_KEY}
    )
    if (
        not isinstance(release, Mapping)
        or set(release) - allowed
        or not required <= set(release)
    ):
        raise PinSetError(
            f"the {label} release inputs are exactly {', '.join(sorted(required))} (pin set v2 "
            "carries no receipt_id: the release statement binds the pin set by its sha256"
            + (
                ""
                if variant is None
                else "; a variant release takes no member_version"
            )
            + ")"
        )
    if not _RELEASE_ID.fullmatch(release.get("release_id") or ""):
        raise PinSetError(
            f"the {label} release_id (uuid) from POST /releases/ is required"
        )
    if not _HEX64.fullmatch(release.get("provenance_sha256") or ""):
        raise PinSetError(f"the {label} provenance_sha256 is 64 lowercase hex")
    provenance = release.get("provenance")
    if variant is not None:
        if isinstance(provenance, Mapping) and OCI_RUNTIMES_KEY in provenance:
            raise PinSetError(
                f"the {label} release provenance signs {OCI_RUNTIMES_KEY}: the variant has "
                "no gVisor runtime"
            )
        shared_rows = [
            row["name"]
            for row in _release_rows(provenance, tee)
            if shape_of_row(tee, row) in SHARED_MACHINE_TYPES[tee]
        ]
        if shared_rows:
            raise PinSetError(
                f"the {label} release pins only the {tee} isolated shape; its provenance "
                f"has the shared row {', '.join(shared_rows)}"
            )
    bound = _release_entries(provenance, entries, tee, label)
    captures = _captures_by_pin(
        tee,
        list(release.get("captures") or []),
        [_pin_name(entry) for entry, _row in bound],
    )
    pins_of_release = [
        (
            _tdx_pin(entry, row)
            if tee == "tdx"
            else _snp_pin(entry, row, captures[_pin_name(entry)])
        )
        for entry, row in bound
    ]
    machine_types = [pin["machine_type"] for pin in pins_of_release]
    if len(set(machine_types)) != len(machine_types):
        raise PinSetError(f"the {label} release pins a shape twice ({machine_types})")
    rendered = {
        "tee_type": tee,
        "release_id": release["release_id"],
        "image_sha256": bound[0][0]["image_sha256"],
        "provenance_sha256": release["provenance_sha256"],
        "pins": pins_of_release,
    }
    if variant is not None:
        rendered[VARIANT_KEY] = variant
        rendered[PLATFORM_NAMES_KEY] = _platform_names(release, variant, label)
        return rendered
    runtimes = release_oci_runtimes(provenance, tee)
    shared = [
        pin
        for pin in pins_of_release
        if pin["machine_type"] in SHARED_MACHINE_TYPES[tee]
    ]
    check_member_version(release, runtimes, bool(shared), tee)
    for pin in shared:
        pin["lower_layers"] = release_lower_layers(provenance, tee)
        if runtimes is not None:
            pin["oci_runtimes"] = list(runtimes)
    return rendered


def render_pin_set(
    pins: Mapping[str, Any],
    *,
    channel: str,
    trust_set_fingerprint: str | None,
    releases: Mapping[str, Mapping[str, Any]],
    variant_releases: Mapping[str, Mapping[str, Mapping[str, Any]]] | None = None,
) -> dict:
    """Render pin set v2 from a loaded trust file and, per TEE, exactly ``{release_id,
    provenance (the loaded document), provenance_sha256, captures (SEV-SNP; [] for TDX)}``;
    ``variant_releases``, ``{variant: {tee: the same inputs}}``, adds each variant's release
    after the standard ones (module docstring).
    """
    if channel not in CHANNELS:
        raise PinSetError(
            f"the channel is one of the sandbox release streams {CHANNELS}"
        )
    if not trust_set_fingerprint or not _HEX64.fullmatch(trust_set_fingerprint):
        raise PinSetError(
            "the readyz trust-set fingerprint (64 lowercase hex) is required"
        )
    tees = [tee for tee in TEE_TYPES if tee in releases]
    if not tees or set(releases) != set(tees):
        raise PinSetError(
            "a pin set holds one release per TEE (tdx, sev-snp), at least one"
        )
    variants = _variant_inputs(variant_releases, tees)
    entries = _pin_entries(pins, tees)
    # A pin named by a row of a variant release's provenance is that release's.
    variant_entries: dict[tuple[str, str], list[dict]] = {}
    for variant, tee, release in variants:
        names = {
            row["name"]
            for row in _release_rows(
                release.get("provenance") if isinstance(release, Mapping) else None, tee
            )
        }
        variant_entries[(variant, tee)] = [
            entry for entry in entries[tee] if _pin_name(entry) in names
        ]
        entries[tee] = [
            entry for entry in entries[tee] if _pin_name(entry) not in names
        ]
    rendered = [_render_release(tee, releases[tee], entries[tee]) for tee in tees]
    for variant, tee, release in variants:
        item = _render_release(
            tee, release, variant_entries[(variant, tee)], variant=variant
        )
        if any(other["release_id"] == item["release_id"] for other in rendered):
            raise PinSetError(
                f"the {tee} {variant} release_id is another release's (a variant release is "
                "its own release)"
            )
        if any(other["image_sha256"] == item["image_sha256"] for other in rendered):
            raise PinSetError(
                f"the {tee} {variant} release's image is another release's (a variant release "
                "is its own image)"
            )
        rendered.append(item)
    names = [pin["measurement_name"] for release in rendered for pin in release["pins"]]
    if len(set(names)) != len(names):
        raise PinSetError("measurement names are unique across the pin set")
    return {
        "schema": PIN_SET_SCHEMA,
        "channel": channel,
        "trust_set_fingerprint": trust_set_fingerprint,
        "releases": rendered,
        "statements": {tee: dict(STATEMENTS[tee]) for tee in tees},
    }


def dumps(pin_set: Mapping[str, Any]) -> bytes:
    """The file bytes: sorted keys, two-space indent, UTF-8, one trailing newline."""
    return (
        json.dumps(pin_set, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")


def _json_file(path: Path) -> dict:
    def unique(pairs):
        document = {}
        for key, value in pairs:
            if key in document:
                raise PinSetError(f"{path}: duplicate key {key}")
            document[key] = value
        return document

    try:
        return json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PinSetError(f"{path}: not JSON") from exc


def _pins_file(path: Path) -> Any:
    """The trust file (YAML); a file that is not UTF-8 YAML is refused like every other input."""
    import yaml

    try:
        return yaml.safe_load(path.read_bytes().decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise PinSetError(f"{path}: not a UTF-8 YAML trust file") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--pins", required=True, type=Path)
    parser.add_argument("--channel", required=True)
    parser.add_argument("--trust-set-fingerprint", required=True)
    for tee in TEE_TYPES:
        parser.add_argument(f"--{tee}-provenance", type=Path)
        parser.add_argument(f"--{tee}-release-id")
        parser.add_argument(
            f"--{tee}-member-version", type=int, choices=list(MEMBER_VERSIONS)
        )
    parser.add_argument("--sev-snp-capture", action="append", type=Path, default=[])
    for variant, variant_tees in VARIANTS.items():
        for tee in variant_tees:
            parser.add_argument(f"--{tee}-{variant}-provenance", type=Path)
            parser.add_argument(f"--{tee}-{variant}-release-id")
    parser.add_argument(
        "--ccel-parser",
        type=Path,
        help="chutes-vm-images' guest-tools/scripts/tdx-ccel.py (default: DEFAULT_CCEL_PARSER)",
    )
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    global _ccel_parser
    try:
        # The parser is found, loaded and checked before any input is read.
        _ccel_parser = ccel_parser_path(args.ccel_parser)
        _tdx_ccel()
        releases = {}
        for tee in TEE_TYPES:
            attribute = tee.replace("-", "_")
            provenance = getattr(args, f"{attribute}_provenance")
            release_id = getattr(args, f"{attribute}_release_id")
            if provenance is None and release_id is None:
                continue
            if provenance is None:
                raise PinSetError(
                    f"--{tee}-provenance is required for the {tee} release"
                )
            member_version = getattr(args, f"{attribute}_member_version")
            releases[tee] = {
                "release_id": release_id,
                "provenance": _json_file(provenance),
                "provenance_sha256": hashlib.sha256(
                    provenance.read_bytes()
                ).hexdigest(),
                "captures": (
                    [_json_file(path) for path in args.sev_snp_capture]
                    if tee == "sev-snp"
                    else []
                ),
            }
            if member_version is not None:
                releases[tee][MEMBER_VERSION_INPUT] = member_version
        if args.sev_snp_capture and "sev-snp" not in releases:
            raise PinSetError("--sev-snp-capture belongs to the sev-snp release")
        variant_releases: dict[str, dict[str, dict]] = {}
        for variant, variant_tees in VARIANTS.items():
            for tee in variant_tees:
                attribute = f"{tee}_{variant}".replace("-", "_")
                provenance = getattr(args, f"{attribute}_provenance")
                release_id = getattr(args, f"{attribute}_release_id")
                if provenance is None and release_id is None:
                    continue
                if provenance is None or release_id is None:
                    raise PinSetError(
                        f"--{tee}-{variant}-provenance and --{tee}-{variant}-release-id "
                        f"name the {tee} {variant} release together"
                    )
                variant_releases.setdefault(variant, {})[tee] = {
                    "release_id": release_id,
                    "provenance": _json_file(provenance),
                    "provenance_sha256": hashlib.sha256(
                        provenance.read_bytes()
                    ).hexdigest(),
                    "captures": [],
                }
        document = render_pin_set(
            _pins_file(args.pins),
            channel=args.channel,
            trust_set_fingerprint=args.trust_set_fingerprint,
            releases=releases,
            variant_releases=variant_releases,
        )
    except (PinSetError, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    args.out.write_bytes(dumps(document))
    return 0


if __name__ == "__main__":
    sys.exit(main())
