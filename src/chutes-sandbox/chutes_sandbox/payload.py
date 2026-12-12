"""The closed SL-07 ``start_sandbox`` payload, checked before any effect; and the shared
member's ``claim_member`` payload.

Every failure is ``body_invalid`` unless named otherwise. Checks (SL-07):

* the closed key set, every key present, canonical JSON (integers only);
* ``sandbox_id`` a lowercase UUID v4; ``role``/``caller_kind`` consistent (``console`` with
  ``password`` and no run, ``agent``/``grader`` with ``runner`` and a run); ``service`` is never
  a start caller;
* ``server_id`` equals the runner's; ``measurement_name`` and ``enrollment_generation`` equal the
  saved Model-A registration;
* the image comes from the measured mirror endpoint under ``sandbox/`` by digest;
* ``process`` is ``{user|null, workdir|null, env}`` with a bounded, well-formed env;
* ``runtime`` equals the static runtime policy of the boundary: runtime policy v2 for its
  storage mode on an isolated shape (``ss.RUNTIME_POLICIES_V2``; a v1 policy,
  with its ``shape``, is refused), the slot class's runtime policy v3 on a shared one
  (``ss.RUNTIME_POLICIES_V3``);
* ``egress_plan`` passes the SL-12 validator against the measured platform endpoints;
* ``client_spki_sha256`` equals the baked client certificate's SPKI;
* ``service_nonce`` is 64 lowercase hex; ``lifetime_max_seconds <= 86400`` and
  ``bootstrap_deadline_seconds <= 600``.

Payload v2 (SL-07) is accepted only with ``role: "runner"``: v1's key set
plus ``run_spec_sha256`` (64 hex); ``caller_kind`` ``runner``, a run and no trial; the image a
registered runner image (``sandbox/runner/<harness>``, its runner build record, no upstream
reference); ``process`` exactly ``{user: null, workdir: null, env: {}}`` (the guest fixes the
runner's process); ``runtime`` the tmpfs policy; ``egress_plan`` SL-12's runner plan (one phase,
the provider host on 443, or empty). For console, agent and grader the v1 key set is unchanged,
so a present ``run_spec_sha256`` (even null) is ``body_invalid``.

**Start payload v3** (SL-07): v1's key set (v2's for the runner) plus
``boundary``, required. ``{"mode": "isolated"}`` on an isolated shape;
``{"member_id": <uuid4>, "mode": "shared_vm", "slot": {"class", "index"}, "trust_domain":
{"id", "kind"}}`` on a shared one. The order of the refusals:

1. the SL-07 fields above, except ``runtime``, and the boundary block's closed form:
   ``body_invalid``;
2. the shape's class (``class_refused``): a boundary mode that is not the shape's class
   (``isolated`` on a shared shape, ``shared_vm`` on an isolated one), and on a shared shape a
   runner or a slot class the shape does not offer;
3. ``runtime`` for the boundary (``body_invalid``); on a shared shape the slot index below the
   shape's ``slots_max`` and the member id the claim's (``body_invalid``), then the trust
   domain (``domain_mismatch``): the member's, and the sandbox's own (``direct`` for a console;
   for an agent or grader its run's or trial's, ``ss.trust_domain_id`` over its own ids).

The agent derives the slot's port, uid base and project quota id from the index and fills
``ledger_head_at_start`` and ``cotenants_at_start`` itself (``chutes_sandbox.member``).

**``claim_member``**: the canonical, closed ``{member_id, server_id,
release_id, measurement_name, enrollment_generation, trust_domain {id, kind}, client_spki_sha256,
service_nonce, lifetime_max_seconds}`` with the registration fields checked as a start's are
(``validate_claim``), and the optional ``oci_runtime``: absent for runc,
``"gvisor"`` for a gVisor claim (``ss.claim_oci_runtime``: an explicit ``"runc"`` is refused, so a
claim has one canonical form).

**The start's runtime**: a shared start payload may name its runtime the same way, an
optional ``oci_runtime: "gvisor"`` (absent: runc; ``ss.claim_oci_runtime``'s one canonical form),
which ``start_request_sha256`` covers; the agent refuses a start whose runtime is not its member's
(``runtime_refused``, nothing appended; ``chutes_sandbox.member``). An isolated start names none
(``body_invalid``). A claimed member's checks take its member version's shape row
(``ss.member_shape_row``: member v2's ``slots_max``).

**``prepare_slots``**: the canonical, closed ``{discard: [<slot
token>], images, member_id, prepare: [{class, index}], trust_domain {id, kind}}`` of a claimed
member: the claim's member and domain, the slot classes the shape offers and indices below its
``slots_max``, and the domain's warm images as start images from the measured mirror
(``validate_prepare``).
"""

from __future__ import annotations

import re
from typing import Any, Mapping

from chutes_sandbox_common import sandbox_egress_plan as plans
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.objects import is_slot_token

from .errors import BodyInvalid, ClassRefused, DomainMismatch
from .pull import check_image_source

PAYLOAD_KEYS = (
    "sandbox_id",
    "run_id",
    "trial_id",
    "role",
    "caller_kind",
    "server_id",
    "release_id",
    "measurement_name",
    "enrollment_generation",
    "image",
    "process",
    "runtime",
    "egress_plan",
    "client_spki_sha256",
    "service_nonce",
    "lifetime_max_seconds",
    "bootstrap_deadline_seconds",
)
PAYLOAD_KEYS_V2 = PAYLOAD_KEYS + ("run_spec_sha256",)
# Start payload v3: v1's (v2's for the runner) plus the boundary.
PAYLOAD_KEYS_V3 = PAYLOAD_KEYS + ("boundary",)
RUNNER_PAYLOAD_KEYS_V3 = PAYLOAD_KEYS_V2 + ("boundary",)
# Start payload v4: the OpenShell variant: v3's key set
# plus ``sandbox_variant: "openshell"`` and the ``openshell`` block sandbox-api sends (its policy,
# the two digests it computed, the providers with their profiles, the fence, a hosted agent's relay
# and its runner issuer's certificate, and the telemetry names its fence denies). A payload without
# ``sandbox_variant`` is v3, unchanged. A variant run's runner (role ``runner``) takes v3's runner
# key set plus ``sandbox_variant`` only: it runs no OpenShell (its session is v5 with
# ``openshell: null``, records v5 with the model relay's ``relay_call``).
PAYLOAD_KEYS_V4 = PAYLOAD_KEYS_V3 + ("sandbox_variant", "openshell")
RUNNER_PAYLOAD_KEYS_V4 = RUNNER_PAYLOAD_KEYS_V3 + ("sandbox_variant",)
OPENSHELL_PAYLOAD_KEYS = (
    "base_policy_sha256",
    "compiled_policy_sha256",
    "fence",
    "policy",
    "providers",
    "relay",
    "relay_ca_bundle_pem",
    # The admitted runner session and its signature ({session, signature},
    # ``ss.RELAY_RUNNER_SESSION_KEYS``) for a hosted agent, null for a direct sandbox; the agent
    # TD holds its relay trust to it (``ss.check_relay_binding``).
    "relay_runner_session",
    "telemetry_denied_names",
)
OPENSHELL_FENCE_KEYS = ("derivation", "plan_sha256")
OPENSHELL_POLICY_MAX = 4 * 1024**2
# The relay CA bundle is the runner session's relay root (one certificate, PEM).
OPENSHELL_RELAY_CA_MAX = ss.MAX_RELAY_ROOT_PEM
OPENSHELL_DENIED_NAMES_MAX = 16
ISOLATED_PAYLOAD_BOUNDARY = {"mode": "isolated"}
SHARED_BOUNDARY_KEYS = ("member_id", "mode", "slot", "trust_domain")
SHARED_SLOT_KEYS = ("class", "index")
# ``prepare_slots``, sandbox-api's change to the member's prepared slots; at most a domain's
# ``warm.count`` bound prepared by one command.
PREPARE_KEYS = ("discard", "images", "member_id", "prepare", "trust_domain")
PREPARED_SLOTS_MAX = 8
CLAIM_KEYS = (
    "member_id",
    "server_id",
    "release_id",
    "measurement_name",
    "enrollment_generation",
    "trust_domain",
    "client_spki_sha256",
    "service_nonce",
    "lifetime_max_seconds",
)
# A claim's or a shared start's optional runtime key.
RUNTIME_KEY = ss.CLAIM_OCI_RUNTIME_KEY
RUNNER_PROCESS = {"user": None, "workdir": None, "env": {}}
IMAGE_KEYS = (
    "mirror",
    "repository",
    "manifest_digest",
    "platform",
    "build_record_sha256",
    "upstream_reference",
)
# Runtime policy v2: one static pair for both TEEs, without a shape (the shape
# is the session's ``platform``, from the measured platform-shapes.json).
RUNTIME_POLICIES = ss.RUNTIME_POLICIES_V2
RUNTIME_TMPFS = RUNTIME_POLICIES["tmpfs"]
RUNTIME_SCRATCH = RUNTIME_POLICIES["scratch"]
LIFETIME_MAX = 86400
BOOTSTRAP_DEADLINE_MAX = 600
MAX_ENV = 256
MAX_ENV_BYTES = 65536
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_RELEASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_USER = re.compile(
    r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?"
)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise BodyInvalid(message)


def _int(value: Any, minimum: int, maximum: int, name: str) -> None:
    _require(
        type(value) is int and minimum <= value <= maximum, f"{name} out of bounds"
    )


def validate_process(process: Any) -> None:
    _require(
        isinstance(process, dict) and set(process) == {"user", "workdir", "env"},
        "process is {user, workdir, env}",
    )
    user, workdir, env = process["user"], process["workdir"], process["env"]
    _require(
        user is None or (isinstance(user, str) and _USER.fullmatch(user)),
        "process.user",
    )
    _require(
        workdir is None
        or (
            isinstance(workdir, str)
            and workdir.startswith("/")
            and len(workdir) <= 4096
            and "\0" not in workdir
        ),
        "process.workdir is an absolute path",
    )
    _require(
        isinstance(env, dict) and len(env) <= MAX_ENV, "process.env is a bounded object"
    )
    size = 0
    for name, value in env.items():
        _require(
            isinstance(name, str) and _ENV_NAME.fullmatch(name), f"env name {name!r}"
        )
        _require(isinstance(value, str) and "\0" not in value, f"env value of {name}")
        size += len(name) + len(value)
    _require(size <= MAX_ENV_BYTES, "process.env is too large")


def validate_image(image: Any, mirror: Mapping[str, str], name: str = "image") -> None:
    """A start's (or a prepared slot's) image: the closed image keys, from the measured mirror
    under ``sandbox/`` by digest, a build record digest or null, an upstream reference or null.
    """
    _require(isinstance(image, dict) and set(image) == set(IMAGE_KEYS), f"{name} keys")
    check_image_source(image, mirror)
    _require(
        image["build_record_sha256"] is None
        or ss.is_hex64(image["build_record_sha256"]),
        f"{name}.build_record_sha256",
    )
    _require(
        image["upstream_reference"] is None
        or (
            isinstance(image["upstream_reference"], str)
            and len(image["upstream_reference"]) <= 512
        ),
        f"{name}.upstream_reference",
    )


def validate_payload(
    payload: Any,
    *,
    server_id: str,
    registration: Mapping[str, Any],
    mirror: Mapping[str, str],
    platform: Mapping[str, Any],
    client_spki_sha256: str,
    shape: Mapping[str, Any],
    member: Mapping[str, Any] | None = None,
) -> dict:
    """Return the payload unchanged when it is a valid SL-07 start payload v3 for this TD's
    ``shape`` (a ``platform-shapes.json`` row), else raise BodyInvalid, ClassRefused or
    DomainMismatch (the module docstring's order). ``member`` is the claim (``{member_id,
    trust_domain}``) of a claimed shared member; a shared start is checked against it.
    """
    _require(isinstance(payload, dict), "the payload is an object")
    runner = payload.get("role") == ss.RUNNER_ROLE
    variant = "sandbox_variant" in payload and not runner
    runner_variant = "sandbox_variant" in payload and runner
    wanted: tuple[str, ...]
    if runner:
        wanted = RUNNER_PAYLOAD_KEYS_V4 if runner_variant else RUNNER_PAYLOAD_KEYS_V3
    else:
        wanted = PAYLOAD_KEYS_V4 if variant else PAYLOAD_KEYS_V3
    if RUNTIME_KEY in payload and not runner and not variant:
        wanted = wanted + (RUNTIME_KEY,)
    _require(
        set(payload) == set(wanted),
        "the payload's key set is not SL-07's start payload v3 (or v4 for the variant)",
    )
    try:
        ss.canonical(payload)
    except ss.SessionError as exc:
        raise BodyInvalid(f"the payload is not canonical JSON: {exc}") from exc
    payload_runtime(payload)
    _require(ss.is_uuid4(payload["sandbox_id"]), "sandbox_id is a lowercase uuid4")
    role, caller = payload["role"], payload["caller_kind"]
    _require(role in ss.ROLES or runner, "role")
    _require(caller in ("password", "runner"), "caller_kind is password or runner")
    if runner:
        _require(caller == "runner", "a runner TD is owned by the runner")
        _require(
            isinstance(payload["run_id"], str)
            and _RUN_ID.fullmatch(payload["run_id"]) is not None,
            "run_id",
        )
        _require(payload["trial_id"] is None, "a runner TD has no trial")
        _require(ss.is_hex64(payload["run_spec_sha256"]), "run_spec_sha256")
    elif role == "console":
        _require(caller == "password", "a console sandbox is owned by the password")
        _require(
            payload["run_id"] is None and payload["trial_id"] is None,
            "a console has no run",
        )
    else:
        _require(caller == "runner", "a run-owned sandbox is owned by the runner")
        for key in ("run_id", "trial_id"):
            _require(
                isinstance(payload[key], str)
                and _RUN_ID.fullmatch(payload[key]) is not None,
                key,
            )
    _require(payload["server_id"] == server_id, "server_id is not this TD's")
    _require(
        payload["measurement_name"] == registration.get("measurement_name"),
        "measurement_name is not the registered one",
    )
    _require(
        type(payload["enrollment_generation"]) is int
        and payload["enrollment_generation"]
        == registration.get("enrollment_generation"),
        "enrollment_generation is not the registered one",
    )
    _require(
        isinstance(payload["release_id"], str)
        and _RELEASE_ID.fullmatch(payload["release_id"]),
        "release_id",
    )
    image = payload["image"]
    validate_image(image, mirror)
    if runner:
        _check_runner_image(image)
        _require(
            payload["process"] == RUNNER_PROCESS,
            "a runner's process is {user: null, workdir: null, env: {}}",
        )
    validate_process(payload["process"])
    try:
        # A plan v2 (the model relay) only for a variant's hosted agent sandbox; every other
        # start refuses it at ``schema``.
        plans.validate_plan(
            payload["egress_plan"],
            platform,
            allow_v2=variant and payload["role"] == "agent",
        )
    except plans.EgressPlanError as exc:
        raise BodyInvalid(f"egress_plan refused: {exc.reason} at {exc.path}") from exc
    _require(
        not runner or payload["egress_plan"] in RUNNER_PLANS,
        "a runner's egress_plan is SL-12's runner plan",
    )
    _require(
        payload["client_spki_sha256"] == client_spki_sha256,
        "client_spki_sha256 is not the baked sandbox-api certificate's",
    )
    _require(ss.is_hex64(payload["service_nonce"]), "service_nonce is 64 lowercase hex")
    _int(payload["lifetime_max_seconds"], 1, LIFETIME_MAX, "lifetime_max_seconds")
    _int(
        payload["bootstrap_deadline_seconds"],
        1,
        BOOTSTRAP_DEADLINE_MAX,
        "bootstrap_deadline",
    )
    mode = boundary_mode(payload)
    row = member_row(shape, member)
    if mode != row["class"]:
        raise ClassRefused(
            f"a {mode} start on a {row['class']} shape ({shape['machine_type']})"
        )
    runtime = payload["runtime"]
    if mode == "isolated":
        storage_mode = (
            runtime.get("storage", {}).get("mode")
            if isinstance(runtime, dict)
            else None
        )
        _require(
            storage_mode in RUNTIME_POLICIES
            and runtime == RUNTIME_POLICIES[storage_mode],
            "runtime is not the static policy",
        )
        _require(
            not runner or runtime == RUNTIME_TMPFS, "a runner's storage mode is tmpfs"
        )
        _require(RUNTIME_KEY not in payload, "an isolated start names no oci_runtime")
        if variant:
            _check_variant(payload, shape)
        if runner_variant:
            _check_runner_variant(payload, shape)
        return payload
    if variant or runner_variant:
        raise ClassRefused("the OpenShell variant runs on an isolated shape only")
    _check_shared(payload, row, member)
    return payload


def payload_runtime(payload: Mapping[str, Any]) -> str:
    """The container runtime a claim or a shared start names (``ss.claim_oci_runtime``):
    ``runc`` without ``oci_runtime``, ``gvisor`` with ``oci_runtime: "gvisor"``; BodyInvalid for
    any other value, an explicit ``"runc"`` included."""
    try:
        return ss.claim_oci_runtime(payload)
    except ss.SessionError as exc:
        raise BodyInvalid(str(exc)) from exc


def member_row(
    shape: Mapping[str, Any], member: Mapping[str, Any] | None
) -> Mapping[str, Any]:
    """The shape row a start or ``prepare_slots`` is checked against: a claimed member's version
    row (``member["member_version"]``, ``ss.member_shape_row``), else the ``SHAPES_V4`` row.
    """
    version = (member or {}).get("member_version", 1)
    return ss.member_shape_row(
        shape["tee_type"], shape["machine_type"], member_version=version
    )


def _check_variant(payload: Mapping[str, Any], shape: Mapping[str, Any]) -> None:
    """Start payload v4's own fields: ``sandbox_variant`` is
    ``openshell``; a direct console sandbox, or a run's hosted agent sandbox (never a grader: a
    variant run is graded in its agent's TD); a TEE with a variant release; no
    ``process.user`` (the identity is the policy's ``process``); ``openshell`` is sandbox-api's
    block: a 1 B to 4 MiB policy string, at most 8 ``{name, profile}`` providers, the received
    and compiled policy digests, the fence ``{derivation, plan_sha256}``, the telemetry names
    (strings), and for an agent the relay ``{address, issuer_spki_sha256, name, port}`` with
    its runner issuer's certificate (PEM), null both for a console. The shapes only: the policy
    is compiled by the start (``chutes_sandbox.openshell.lifecycle``), whose fence must equal
    ``egress_plan`` and whose digests, relay and certificate must be the block's.
    """
    _require(payload["sandbox_variant"] == ss.OPENSHELL_VARIANT, "sandbox_variant")
    if shape["tee_type"] not in ss.OPENSHELL_TEE_TYPES:
        raise ClassRefused(f"no OpenShell variant release for {shape['tee_type']}")
    hosted = payload["role"] == "agent"
    _require(
        payload["role"] in ("console", "agent"),
        "the variant starts a direct console sandbox or a run's hosted agent sandbox",
    )
    _require(
        payload["process"]["user"] is None,
        "a variant sandbox's identity is its policy's process section",
    )
    block = payload["openshell"]
    _require(
        isinstance(block, dict) and set(block) == set(OPENSHELL_PAYLOAD_KEYS),
        f"openshell is {{{', '.join(OPENSHELL_PAYLOAD_KEYS)}}}",
    )
    for name in ("base_policy_sha256", "compiled_policy_sha256"):
        _require(ss.is_hex64(block[name]), f"openshell.{name} is 64 lowercase hex")
    fence = block["fence"]
    _require(
        isinstance(fence, dict)
        and set(fence) == set(OPENSHELL_FENCE_KEYS)
        and fence["derivation"] == ss.OPENSHELL_FENCE_DERIVATION
        and ss.is_hex64(fence["plan_sha256"]),
        "openshell.fence is {derivation: openshell-endpoints-v1, plan_sha256}",
    )
    names = block["telemetry_denied_names"]
    _require(
        isinstance(names, list)
        and 1 <= len(names) <= OPENSHELL_DENIED_NAMES_MAX
        and all(isinstance(name, str) and 0 < len(name) <= 253 for name in names),
        "openshell.telemetry_denied_names is a list of names",
    )
    relay, bundle = block["relay"], block["relay_ca_bundle_pem"]
    runner_session = block["relay_runner_session"]
    if hosted:
        _require(
            isinstance(relay, dict) and set(relay) == set(ss.OPENSHELL_RELAY_KEYS),
            "a hosted agent's openshell.relay is {address, issuer_spki_sha256, name, port}",
        )
        _require(
            ss.is_hex64(relay["issuer_spki_sha256"]),
            "openshell.relay.issuer_spki_sha256 is 64 lowercase hex",
        )
        _require(
            isinstance(bundle, str)
            and 0 < len(bundle) <= OPENSHELL_RELAY_CA_MAX
            and bundle.isascii(),
            "a hosted agent's openshell.relay_ca_bundle_pem is the runner's relay root (PEM)",
        )
        _require(
            isinstance(runner_session, dict)
            and set(runner_session) == set(ss.RELAY_RUNNER_SESSION_KEYS)
            and isinstance(runner_session["session"], dict)
            and isinstance(runner_session["signature"], str),
            "a hosted agent's openshell.relay_runner_session is {session, signature}",
        )
    else:
        _require(
            relay is None and bundle is None and runner_session is None,
            "a direct sandbox's openshell.relay, relay_ca_bundle_pem and "
            "relay_runner_session are null",
        )
    policy = block["policy"]
    _require(
        isinstance(policy, str)
        and 1 <= len(policy.encode("utf-8")) <= OPENSHELL_POLICY_MAX
        and "\0" not in policy,
        "openshell.policy is 1 B to 4 MiB of UTF-8",
    )
    providers = block["providers"]
    _require(
        isinstance(providers, list)
        and len(providers) <= ss.OPENSHELL_MAX_PROVIDERS
        and all(
            isinstance(item, dict)
            and set(item) == {"name", "profile"}
            and isinstance(item["profile"], dict)
            for item in providers
        ),
        "openshell.providers is at most 8 {name, profile}",
    )


def _check_runner_variant(payload: Mapping[str, Any], shape: Mapping[str, Any]) -> None:
    """A variant run's runner: ``sandbox_variant`` is
    ``openshell`` on a TEE with a variant release; everything else is v3's runner payload. Its
    session is v5 with role ``runner`` and ``openshell: null`` (``chutes_sandbox.session``).
    """
    _require(payload["sandbox_variant"] == ss.OPENSHELL_VARIANT, "sandbox_variant")
    if shape["tee_type"] not in ss.OPENSHELL_TEE_TYPES:
        raise ClassRefused(f"no OpenShell variant release for {shape['tee_type']}")


def boundary_mode(payload: Mapping[str, Any]) -> str:
    """The closed boundary block of a start payload v3: ``{"mode": "isolated"}``, or
    ``{member_id, mode: "shared_vm", slot: {class, index}, trust_domain: {id, kind}}`` with a
    lowercase uuid4, a string class, an integer index and a 64-hex id of a known kind. Returns its
    mode; BodyInvalid for any other block."""
    boundary = payload.get("boundary")
    _require(isinstance(boundary, dict), "boundary is an object")
    mode = boundary.get("mode")
    if mode == "isolated":
        _require(
            boundary == ISOLATED_PAYLOAD_BOUNDARY, 'boundary is {"mode": "isolated"}'
        )
        return mode
    _require(mode == "shared_vm", "boundary.mode is isolated or shared_vm")
    _require(
        set(boundary) == set(SHARED_BOUNDARY_KEYS),
        "a shared boundary is {member_id, mode, slot, trust_domain}",
    )
    _require(
        ss.is_uuid4(boundary["member_id"]), "boundary.member_id is a lowercase uuid4"
    )
    slot = boundary["slot"]
    _require(
        isinstance(slot, dict) and set(slot) == set(SHARED_SLOT_KEYS),
        "boundary.slot is {class, index}",
    )
    _require(isinstance(slot["class"], str), "boundary.slot.class is a slot class name")
    _require(
        type(slot["index"]) is int and slot["index"] >= 0,
        "boundary.slot.index is a slot index",
    )
    domain = boundary["trust_domain"]
    _require(
        isinstance(domain, dict) and set(domain) == {"id", "kind"},
        "boundary.trust_domain is {id, kind}",
    )
    _require(
        domain["kind"] in ss.TRUST_DOMAIN_KINDS and ss.is_hex64(domain["id"]),
        "boundary.trust_domain is a 64-hex id of kind direct, run or trial",
    )
    return mode


def _check_shared(
    payload: Mapping[str, Any],
    row: Mapping[str, Any],
    member: Mapping[str, Any] | None,
) -> None:
    """A shared start's class, runtime, slot index, member and trust domain (steps 2 and 3)."""
    boundary = payload["boundary"]
    slot = boundary["slot"]
    if payload["role"] == ss.RUNNER_ROLE:
        raise ClassRefused("a runner never shares a VM")
    if slot["class"] not in row["classes"]:
        raise ClassRefused(f"the shape offers no slot class {slot['class']!r}")
    _require(
        payload["runtime"] == ss.RUNTIME_POLICIES_V3[slot["class"]],
        "runtime is not the slot class's runtime policy v3",
    )
    _require(
        slot["index"] < row["slots_max"],
        f"boundary.slot.index is below the shape's slots_max {row['slots_max']}",
    )
    if member is None:
        return
    _require(
        boundary["member_id"] == member["member_id"],
        "boundary.member_id is not this member's",
    )
    domain = boundary["trust_domain"]
    if domain != member["trust_domain"]:
        raise DomainMismatch("the start names another trust domain than the member's")
    kind = domain["kind"]
    if payload["role"] == "console":
        if kind != "direct":
            raise DomainMismatch("a console starts only in a direct trust domain")
        return
    if kind not in ("run", "trial"):
        raise DomainMismatch(
            "an agent or grader starts only in its run's or trial's domain"
        )
    parts = (
        (payload["run_id"],)
        if kind == "run"
        else (payload["run_id"], payload["trial_id"])
    )
    if domain["id"] != ss.trust_domain_id(kind, *parts):
        raise DomainMismatch(
            f"the member's {kind} trust domain is not this sandbox's own {kind}"
        )


def validate_prepare(
    payload: Any,
    *,
    member: Mapping[str, Any],
    shape: Mapping[str, Any],
    mirror: Mapping[str, str],
) -> dict:
    """Return the ``prepare_slots`` payload unchanged when it is valid for this claimed member
    (``member``: the claim's ``{member_id, trust_domain}``) of the shared ``shape``, else raise
    BodyInvalid, ClassRefused or DomainMismatch, in this order:

    1. the canonical, closed ``{discard, images, member_id, prepare, trust_domain}``:
       ``discard`` at most the shape's ``slots_max`` distinct slot tokens; ``prepare`` at most
       ``PREPARED_SLOTS_MAX`` ``{class, index}`` in increasing index order; ``images`` at most
       ``ss.PREPARED_IMAGES_MAX`` distinct start images (``validate_image``), each from the
       measured mirror by digest (``body_invalid``);
    2. ``member_id`` the claim's (``body_invalid``), ``trust_domain`` the claim's
       (``domain_mismatch``);
    3. each class one the shape offers (``class_refused``) and each index below its
       ``slots_max`` (``body_invalid``)."""
    _require(isinstance(payload, dict), "prepare_slots is an object")
    _require(
        set(payload) == set(PREPARE_KEYS),
        "prepare_slots is {discard, images, member_id, prepare, trust_domain}",
    )
    try:
        ss.canonical(payload)
    except ss.SessionError as exc:
        raise BodyInvalid(f"prepare_slots is not canonical JSON: {exc}") from exc
    _require(ss.is_uuid4(payload["member_id"]), "member_id is a lowercase uuid4")
    domain = payload["trust_domain"]
    _require(
        isinstance(domain, dict)
        and set(domain) == {"id", "kind"}
        and domain["kind"] in ss.TRUST_DOMAIN_KINDS
        and ss.is_hex64(domain["id"]),
        "trust_domain is {id: 64 hex, kind: direct | run | trial}",
    )
    row = member_row(shape, member)
    discard = payload["discard"]
    _require(
        isinstance(discard, list)
        and len(discard) <= row["slots_max"]
        and all(is_slot_token(token) for token in discard)
        and len(set(discard)) == len(discard),
        "discard is a list of distinct slot tokens",
    )
    slots = payload["prepare"]
    _require(
        isinstance(slots, list) and len(slots) <= PREPARED_SLOTS_MAX,
        f"prepare is a list of at most {PREPARED_SLOTS_MAX}",
    )
    previous = -1
    for slot in slots:
        _require(
            isinstance(slot, dict)
            and set(slot) == set(SHARED_SLOT_KEYS)
            and isinstance(slot["class"], str)
            and type(slot["index"]) is int
            and slot["index"] > previous,
            "each slot to prepare is {class, index}, in increasing index order",
        )
        previous = slot["index"]
    images = payload["images"]
    _require(
        isinstance(images, list) and len(images) <= ss.PREPARED_IMAGES_MAX,
        f"images is a list of at most {ss.PREPARED_IMAGES_MAX}",
    )
    digests = []
    for image in images:
        validate_image(image, mirror, "images[]")
        digests.append(image["manifest_digest"])
    _require(len(set(digests)) == len(digests), "images names each image once")
    _require(
        payload["member_id"] == member["member_id"], "member_id is not this member's"
    )
    if domain != member["trust_domain"]:
        raise DomainMismatch(
            "prepare_slots names another trust domain than the member's"
        )
    for slot in slots:
        if slot["class"] not in row["classes"]:
            raise ClassRefused(f"the shape offers no slot class {slot['class']!r}")
        _require(
            slot["index"] < row["slots_max"],
            f"a slot index is below the shape's slots_max {row['slots_max']}",
        )
    return payload


def validate_claim(
    payload: Any,
    *,
    server_id: str,
    registration: Mapping[str, Any],
    client_spki_sha256: str,
) -> dict:
    """Return the ``claim_member`` payload unchanged when it is canonical and closed with a
    lowercase uuid4 ``member_id``, this TD's ``server_id``, the registered
    ``measurement_name`` and ``enrollment_generation``, a release id, a trust domain ``{id,
    kind}`` (64 hex, ``direct``, ``run`` or ``trial``), the baked client certificate's SPKI, a
    64-hex ``service_nonce``, ``lifetime_max_seconds`` 1..86400 and an optional ``oci_runtime``
    (``payload_runtime``); else BodyInvalid."""
    _require(isinstance(payload, dict), "the claim is an object")
    keys = CLAIM_KEYS + ((RUNTIME_KEY,) if RUNTIME_KEY in payload else ())
    _require(set(payload) == set(keys), "the claim's key set is not claim_member's")
    try:
        ss.canonical(payload)
    except ss.SessionError as exc:
        raise BodyInvalid(f"the claim is not canonical JSON: {exc}") from exc
    payload_runtime(payload)
    _require(ss.is_uuid4(payload["member_id"]), "member_id is a lowercase uuid4")
    _require(payload["server_id"] == server_id, "server_id is not this TD's")
    _require(
        payload["measurement_name"] == registration.get("measurement_name"),
        "measurement_name is not the registered one",
    )
    _require(
        type(payload["enrollment_generation"]) is int
        and payload["enrollment_generation"]
        == registration.get("enrollment_generation"),
        "enrollment_generation is not the registered one",
    )
    _require(
        isinstance(payload["release_id"], str)
        and _RELEASE_ID.fullmatch(payload["release_id"]),
        "release_id",
    )
    domain = payload["trust_domain"]
    _require(
        isinstance(domain, dict)
        and set(domain) == {"id", "kind"}
        and domain["kind"] in ss.TRUST_DOMAIN_KINDS
        and ss.is_hex64(domain["id"]),
        "trust_domain is {id: 64 hex, kind: direct | run | trial}",
    )
    _require(
        payload["client_spki_sha256"] == client_spki_sha256,
        "client_spki_sha256 is not the baked sandbox-api certificate's",
    )
    _require(ss.is_hex64(payload["service_nonce"]), "service_nonce is 64 lowercase hex")
    _int(payload["lifetime_max_seconds"], 1, LIFETIME_MAX, "lifetime_max_seconds")
    return payload


# Every runner plan a runner start may carry (each provider's, the dual-provider plan of a QA run
# whose judge is on the other provider, the oracle run's): the shared module's ``runner_plans``.
RUNNER_PLANS = ss.runner_plans()


def _check_runner_image(image: Mapping[str, Any]) -> None:
    """A runner image: ``sandbox/runner/<harness>``, named by its runner build record."""
    repository = image["repository"]
    _require(
        repository.startswith(ss.RUNNER_REPOSITORY_PREFIX)
        and len(repository) > len(ss.RUNNER_REPOSITORY_PREFIX),
        "a runner image is sandbox/runner/<harness>",
    )
    _require(
        ss.is_hex64(image["build_record_sha256"]),
        "a runner image names its runner build record",
    )
    _require(
        image["upstream_reference"] is None, "a runner image has no upstream reference"
    )


def registration_identity(document: Mapping[str, Any]) -> dict:
    """The cross-check values from the saved ``model-a-registration.json``."""
    response = document.get("registration_response") or {}
    return {
        "server_id": document.get("server_id"),
        "measurement_name": response.get("measurement_name"),
        "enrollment_generation": document.get("enrollment_generation"),
    }
