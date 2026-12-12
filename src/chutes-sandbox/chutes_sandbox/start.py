"""``start_sandbox`` (SL-07), single use, on an isolated shape.

Order: (1) parse the closed start payload v3 (``payload.validate_payload``: a ``shared_vm``
boundary on this isolated shape is ``class_refused``); (2) single use,
atomically (one ``asyncio.Lock`` for the whole start; the state file is created with
``O_CREAT | O_EXCL``); (3) refuse a provisioned boot, a TD that allows unprivileged user
namespaces (``readback_mismatch``) and a TD that is not the measured
``platform-shapes.json`` row for its CPU count (its TEE from the guest's device nodes,
``readback_mismatch``; its CPU count, ``resources_failed``); (4) resources, storage, the digest
pull, the namespace and the container (created, not started), all read back, the resources into
the session's ``resources`` block; (5) keys and session v4 (with the ``platform`` block and the
clocksource read back, and the isolated ``boundary``), sandboxd, the egress units fenced and,
when the plan has any rule, the DoT probe (retried within its budget, ``dot_probe_plan``); (6)
state ``bootstrap`` and the ack ``{status: "ok", detail: canonical({start_request_sha256,
session_sha256})}``.

A shared shape's starts are ``chutes_sandbox.member.MemberStarter``'s; it reuses this module's
acks and the session signing below (``sign_sandbox_session``).

On failure: T and S are dropped, the container, namespace, storage, units and cgroups are
removed (best effort per step, the whole cleanup bounded at 60 s), the failure is recorded, the
ack is ``{status: "failed", detail: canonical({code, message})}``, and the TD powers off 10 s
later so the ack leaves first; a cleanup error never skips the record, the ack or the
power-off. A different second payload gets ``already_started`` and the same power-off. The
whole start is bounded at 900 s (``start_deadline``), its failed ack included: the cleanup runs
before the ack only within what is left of the 900 s, and otherwise goes on after the ack, the
power-off waiting for it (still bounded at 60 s), so the ack never eats into the API's delivery
margin. Power-off is requested once.

Role ``runner`` (payload v2): the namespace takes the runner table (the relay DNAT
to the measured ``api-endpoint.json``); the container is created with the runner posture and the
one SL-19 socket bind (``<run_root>/<id>/runner``, created root 0711 before the create) and read
back as such; R is generated, its public half enters the session and its private half is staged
as ``release.key`` through the runner's sandboxd drop-in; the relay socket starts with the egress
units. No other role reaches any of these steps.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Awaitable, Callable, Mapping

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import SANDBOXD_VERSION
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from . import container, keys, launch, network, pull, resources, storage
from .errors import (
    ClassRefused,
    DnsUnavailable,
    ProvisionedBoot,
    ReadbackMismatch,
    SessionFailed,
    StartError,
)
from .host import Host
from .measured import MeasuredConfig, check_platform, load_measured, shape_class
from .payload import registration_identity, validate_payload
from .serving_leaf import build_relay_leaf, build_relay_root, build_serving_leaf
from .session import build_session, sign_session
from .state import StateFile

logger = logging.getLogger("chutes_sandbox.start")

START_DEADLINE_SECONDS = 900
FAILURE_POWEROFF_DELAY_SECONDS = 10
# The whole failure cleanup is bounded: the failed ack follows at most this long after the
# failure (or the 900 s start deadline); power-off is the backstop for whatever remains.
CLEANUP_BOUND_SECONDS = 60
# The DoT probe's retries (``dot_probe_plan``): its whole budget, the sleep before each attempt
# after a failed one (the last repeats), and the margin it leaves before the failure cleanup's
# bound ahead of the ack.
PROBE_BUDGET_SECONDS = 90
PROBE_SLEEPS_SECONDS = (1, 2, 4, 8, 16)
PROBE_ACK_MARGIN_SECONDS = 5
# The first attempt's least bound: the DoT client's own worst case (``chutes_sandbox_egress.dot``:
# the second resolver asked after the 0.5 s hedge, its connect and two reads at 5 s each).
PROBE_FIRST_ATTEMPT_SECONDS = 16
# The last error's part of the failed ack's message (the ack keeps 500 characters).
PROBE_DETAIL_MAX = 400
# The kernel's clocksource, read back into session v3's platform block (informative).
CLOCKSOURCE_PATH = "devices/system/clocksource/clocksource0/current_clocksource"

Sleep = Callable[[float], Awaitable[None]]


def read_clocksource(host: Host) -> str:
    """``current_clocksource`` under the TD's ``/sys``; ReadbackMismatch when unreadable or not
    1..32 printable characters (session v3's ``platform.clocksource``)."""
    try:
        value = (host.paths.sys_root / CLOCKSOURCE_PATH).read_text("ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise ReadbackMismatch(f"the clocksource is unreadable: {exc}") from exc
    if not 1 <= len(value) <= 32 or not all(" " <= char <= "~" for char in value):
        raise ReadbackMismatch(f"the clocksource reads back as {value!r}")
    return value


def ok_ack(start_request_sha256: str, session_sha256: str) -> dict:
    detail = ss.canonical(
        {"start_request_sha256": start_request_sha256, "session_sha256": session_sha256}
    ).decode("ascii")
    return {"status": "ok", "detail": detail}


def ok_detail_ack(detail: Mapping[str, Any]) -> dict:
    """An ok ack with a canonical detail of its command's (the shared member's commands)."""
    return {"status": "ok", "detail": ss.canonical(dict(detail)).decode("ascii")}


def failed_ack(code: str, message: str, reason: str | None = None) -> dict:
    """``{status: "failed", detail: canonical({code, message})}``; ``slot_unavailable`` adds
    its closed ``reason``."""
    detail: dict = {"code": code, "message": message[:500]}
    if reason is not None:
        detail["reason"] = reason
    return {"status": "failed", "detail": ss.canonical(detail).decode("ascii")}


def error_ack(exc: StartError) -> dict:
    """The failed ack of a raised start error, its reason included."""
    return failed_ack(exc.code, str(exc), getattr(exc, "reason", None))


def load_registration(host: Host, server_id: str) -> dict:
    """The saved Model-A registration's cross-check values; SessionFailed when it is unreadable
    or names another server."""
    try:
        document = json.loads(host.paths.registration.read_text("ascii"))
    except (OSError, ValueError) as exc:
        raise SessionFailed("the saved Model-A registration is unavailable") from exc
    identity = registration_identity(document)
    if identity["server_id"] != server_id:
        raise SessionFailed("the saved registration names another server")
    return identity


def provisioned_boot_reason(
    reason_of: Callable[[str, str], str | None] | None,
    sentinel_path: str,
    owner_ssh_user: str,
) -> str | None:
    if reason_of is None:
        from chutes_agent.runner import provisioned_boot_reason as reason_of
    return reason_of(sentinel_path, owner_ssh_user)


def load_boot(host: Host):
    """The boot certificate and key (``SessionFailed`` when unreadable)."""
    try:
        boot_certificate = x509.load_pem_x509_certificate(
            host.paths.boot_cert.read_bytes()
        )
        boot_key = keys.load_boot_key(host.paths.boot_key)
    except (OSError, ValueError) as exc:
        raise SessionFailed("the boot certificate or key is unreadable") from exc
    return boot_certificate, boot_key


@dataclass
class SessionSigner:
    """What a start's session signing needs: the boot certificate and key (``load_boot``, read at
    each signing; OpenSSL's key check, most of a load's time, about 20 ms for the tests' RSA-2048
    key and 185 ms for the image's RSA-4096 one, runs on a key's first load only,
    ``keys.load_boot_key``) and S's serving leaf over the start request.
    ``sign_sandbox_session`` makes one for each session it signs and drops its boot key
    (``discard``) once that session is signed: for an isolated start's one session, and for each
    session a shared start signs under the member's lock (signing outside the lock would hold the
    key across the whole ``slot_open`` commit), so the key is never held across a ledger append.
    It never leaves the agent's memory."""

    boot_certificate: x509.Certificate
    boot_key: Any
    leaf: x509.Certificate
    start_request_sha256: str

    def discard(self) -> None:
        """Drop the boot key: no session is signed with this signer after it."""
        self.boot_key = None


def session_signer(
    host: Host, payload: Mapping[str, Any], sandbox_keys: keys.SandboxKeys
) -> SessionSigner:
    """The start's ``SessionSigner``: the boot material read and S's leaf issued over the start
    request's sha256 (``SessionFailed`` when the boot material is unreadable)."""
    boot_certificate, boot_key = load_boot(host)
    start_request_sha256 = ss.canonical_sha256(payload)
    leaf = build_serving_leaf(
        issuer_certificate=boot_certificate,
        issuer_private_key=boot_key,
        leaf_public_key=sandbox_keys.serving.public_key(),
        sandbox_id=payload["sandbox_id"],
        start_request_sha256=start_request_sha256,
    )
    return SessionSigner(boot_certificate, boot_key, leaf, start_request_sha256)


def sign_sandbox_session(
    host: Host,
    payload: Mapping[str, Any],
    installed: Mapping[str, Any],
    sandbox_keys: keys.SandboxKeys,
    *,
    boundary: Mapping[str, Any],
    release: x25519.X25519PrivateKey | None = None,
    openshell: Mapping[str, Any] | None = None,
    oci_runtime: Mapping[str, Any] | None = None,
    relay_root_key: ec.EllipticCurvePrivateKey | None = None,
) -> tuple[dict, str, dict]:
    """Build session v4 (v5 for a gVisor slot's ``oci_runtime`` block, or the variant's
    ``openshell``) over ``payload``, the read-back ``installed`` and ``boundary``, sign it
    with the boot key (and S's leaf), verify the signature, and return ``(session, signature,
    credentials)``: the credential files of ``launch.CREDENTIALS`` (``sandboxd.json`` excepted;
    ``release.key`` for role ``runner``). The boot material and leaf are this signing's own
    ``SessionSigner`` (``session_signer``), whose boot key is dropped once the session is
    signed. ``relay_root_key`` (a variant run's runner): the relay root's key;
    its certificate is made here (``build_relay_root``, valid from the session's ``issued_at`` at
    whole seconds for the session's lifetime) and named in the session's keys, so the boot key's
    signature over the session binds it."""
    runner = payload["role"] == ss.RUNNER_ROLE
    keyed = runner or openshell is not None
    if keyed != (release is not None):
        raise SessionFailed("R belongs to role runner or the variant, and only to them")
    issued_at, relay_root = None, None
    if relay_root_key is not None:
        issued_at = ss.wall_time()
        lifetime = timedelta(seconds=payload["lifetime_max_seconds"])
        end = ss.session_lifetime_end(
            {
                "issued_at": issued_at,
                "lifetime_max_seconds": payload["lifetime_max_seconds"],
            }
        )
        start = (end - lifetime).replace(microsecond=0)
        try:
            relay_root = build_relay_root(
                relay_root_key,
                not_before=start,
                not_after=start + lifetime,
                name=ss.RELAY_ROOT_NAME,
            )
        except ss.SessionError as exc:
            raise SessionFailed(f"the relay root cannot be built: {exc}") from exc
    signer = session_signer(host, payload, sandbox_keys)
    try:
        session = build_session(
            payload,
            installed,
            transcript_public_hex=ss.transcript_public_hex(sandbox_keys.transcript),
            serving_leaf_spki_sha256=ss.spki_sha256(signer.leaf),
            boot_certificate=signer.boot_certificate,
            sandboxd_version=SANDBOXD_VERSION,
            key_release_x25519=(keys.release_public_hex(release) if keyed else None),
            boundary=boundary,
            openshell=openshell,
            oci_runtime=oci_runtime,
            issued_at=issued_at,
            relay_root=relay_root,
        )
        signature = sign_session(session, signer.boot_key)
    finally:
        signer.discard()
    if not ss.verify_session_signature(
        session,
        signature,
        signer.boot_certificate.public_bytes(serialization.Encoding.PEM),
    ):
        raise SessionFailed("the session signature does not verify")
    credentials = {
        "transcript.key": keys.private_pem(sandbox_keys.transcript),
        "serving.key": keys.private_pem(sandbox_keys.serving),
        "serving.crt": signer.leaf.public_bytes(serialization.Encoding.PEM),
        "issuer.crt": signer.boot_certificate.public_bytes(serialization.Encoding.PEM),
        "session.json": ss.canonical(session),
        "session.sig": signature.encode("ascii"),
    }
    if keyed:
        credentials["release.key"] = keys.private_pem(release)
    return session, signature, credentials


def relay_handover(
    session: Mapping[str, Any],
    address: str,
    root_key: ec.EllipticCurvePrivateKey,
    *,
    now=None,
) -> bytes:
    """A variant run's runner's relay handover, as the canonical JSON of
    ``{address, chain_pem, key_pem}``: a P-256 key made here, in TD memory, and the one leaf for it
    the relay root's key ``root_key`` signs
    (``build_relay_leaf``: the relay name ``ss.RELAY_ROOT_NAME`` its one DNS name, the root's
    authorityKeyIdentifier, within the root's validity and the runner session's end), its chain
    (the leaf, then the root the signed ``session`` names) and the TD's VPC address. Held to the
    shared module's rules before it leaves this function (``ss.check_relay_root``,
    ``ss.check_relay_handover``, ``ss.check_relay_leaf(session=...)``), so the producer and the
    runner check the same thing. The boot key signs no relay certificate. The caller drops the
    root key once this returns; the bytes go only into sandboxd's credentials on /run (TD
    memory), never to a host-visible disk, a record, a log or an export; SessionFailed
    otherwise."""
    relay_key = ec.generate_private_key(ec.SECP256R1())
    try:
        root_pem = session["keys"]["relay_root_cert_pem"]
        root = ss.check_relay_root(root_pem, session=session)
        leaf = build_relay_leaf(
            issuer_certificate=root,
            issuer_private_key=root_key,
            leaf_public_key=relay_key.public_key(),
            name=ss.RELAY_ROOT_NAME,
            not_after=ss.session_lifetime_end(session),
            now=now,
        )
        chain = leaf.public_bytes(serialization.Encoding.PEM) + root.public_bytes(
            serialization.Encoding.PEM
        )
        handover = {
            "address": address,
            "chain_pem": chain.decode("ascii"),
            "key_pem": keys.private_pem(relay_key).decode("ascii"),
        }
        ss.check_relay_handover(handover)
        ss.check_relay_leaf(
            handover["chain_pem"], session=session, name=ss.RELAY_ROOT_NAME, now=now
        )
        return ss.canonical(handover)
    except (ss.SessionError, KeyError) as exc:
        raise SessionFailed(f"the relay handover is refused: {exc}") from exc
    finally:
        del root_key, relay_key


def probe_until(ack_by: float, cleanup_bound: float = CLEANUP_BOUND_SECONDS) -> float:
    """The monotonic time a start's DoT probe ends by: its ack's time less the failure cleanup's
    bound and ``PROBE_ACK_MARGIN_SECONDS``, so a failed probe's ack still leaves in time.
    """
    return ack_by - cleanup_bound - PROBE_ACK_MARGIN_SECONDS


async def dot_probe_plan(
    probe: Callable[..., Awaitable[None]] | None,
    plan: Mapping[str, Any],
    measured: MeasuredConfig,
    *,
    sleep: Sleep = asyncio.sleep,
    monotonic: Callable[[], float] = time.monotonic,
    until: float | None = None,
) -> None:
    """The DoT probe when the plan has any rule (``dns_unavailable_at_start``), retried.

    The budget is ``min(PROBE_BUDGET_SECONDS, until - now)`` (``until``: ``probe_until`` of the
    start's ack time; None: the whole ``PROBE_BUDGET_SECONDS``). Each attempt runs under
    ``asyncio.wait_for`` with what is left of the budget, and the first one that answers ends the
    probe, so a healthy start probes once. The first attempt always runs, bounded by at least
    ``PROBE_FIRST_ATTEMPT_SECONDS`` (the DoT client's own worst case), so a start that reaches the
    probe late still gets one whole attempt, as before the retries. After a failed attempt the
    probe sleeps ``PROBE_SLEEPS_SECONDS`` (1, 2, 4, 8 and 16 s, then 16 s before each later
    attempt), but only when the next attempt can still start inside the budget: no sleep and no
    later attempt runs past it. An attempt whose SYNs are dropped fails in about 5.5 s (the DoT
    client's 5 s connect bound and 0.5 s hedge), so its sleeps are 1, 2, 4, 8, 16 and 16 s within
    the 90 s. When the budget ends, ``DnsUnavailable`` names the attempt count, the time spent and
    the last error's class and text (the resolvers' addresses and their exception classes); a
    success after a failed attempt is logged at warning with its attempt count."""
    if not any(
        (plan.get(phase) or {}).get("allow") for phase in ("setup", "agent", "grading")
    ):
        return
    if probe is None:
        from chutes_sandbox_egress.dot import probe
    started = monotonic()
    budget = PROBE_BUDGET_SECONDS if until is None else until - started
    deadline = started + min(PROBE_BUDGET_SECONDS, budget)
    attempts = 0
    last: Exception | None = None
    while True:
        remaining = deadline - monotonic()
        if attempts and remaining <= 0:
            break
        attempts += 1
        bound = (
            remaining if attempts > 1 else max(remaining, PROBE_FIRST_ATTEMPT_SECONDS)
        )
        try:
            await asyncio.wait_for(
                probe(measured.dns_upstreams, measured.ca_bundle_path), bound
            )
        except Exception as exc:  # noqa: BLE001 - any DoT failure is the closed code
            last = exc
        else:
            if attempts > 1:
                logger.warning(
                    "a pinned DoT resolver answered at attempt %d after %.1f s",
                    attempts,
                    monotonic() - started,
                )
            return
        pause = PROBE_SLEEPS_SECONDS[min(attempts, len(PROBE_SLEEPS_SECONDS)) - 1]
        if monotonic() + pause >= deadline:
            break
        await sleep(pause)
    text = str(last)
    detail = type(last).__name__ + (f": {text}" if text else "")
    raise DnsUnavailable(
        f"no pinned DoT resolver answered in {attempts} "
        f"attempt{'s' if attempts != 1 else ''} over "
        f"{monotonic() - started:.0f} s: {detail[:PROBE_DETAIL_MAX]}"
    ) from last


def request_digest(payload: Any) -> str:
    """``start_request_sha256``; a payload that is not canonical JSON still gets a stable digest
    so its failure can be recorded and replayed."""
    try:
        return ss.canonical_sha256(payload)
    except (ss.SessionError, TypeError, ValueError):
        text = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=repr)
        return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


class SandboxStarter:
    """The agent's sandbox controller: start, single use, failure and retirement."""

    def __init__(
        self,
        *,
        server_id: str,
        provision_sentinel_path: str,
        owner_ssh_user: str,
        host: Host | None = None,
        sleep: Sleep = asyncio.sleep,
        keys_factory: Callable[[], keys.SandboxKeys] = keys.generate,
        release_factory: Callable[[], x25519.X25519PrivateKey] = keys.generate_release,
        dot_probe: Callable[..., Awaitable[None]] | None = None,
        provisioned_boot_reason: Callable[[str, str], str | None] | None = None,
        start_deadline: float = START_DEADLINE_SECONDS,
        cleanup_bound: float = CLEANUP_BOUND_SECONDS,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self.server_id = server_id
        self.provision_sentinel_path = provision_sentinel_path
        self.owner_ssh_user = owner_ssh_user
        self.host = host or Host()
        self.sleep = sleep
        self.keys_factory = keys_factory
        self.release_factory = release_factory
        self.dot_probe = dot_probe
        self._provisioned_boot_reason = provisioned_boot_reason
        self.start_deadline = start_deadline
        self.cleanup_bound = cleanup_bound
        self.monotonic = monotonic
        self.lock = asyncio.Lock()
        self.state = StateFile(self.host.paths.state_file)
        self.poweroff_requested = False
        self._background: set[asyncio.Task] = set()
        self._keys: keys.SandboxKeys | None = None
        self._release: x25519.X25519PrivateKey | None = None
        # A variant run's runner's relay root key, from its session's signing
        # until its one relay leaf is signed (memory only; dropped then, or on any failure).
        self._relay_root_key: ec.EllipticCurvePrivateKey | None = None

    # entry point -------------------------------------------------------------------------

    async def start(self, payload: Any) -> dict:
        digest = request_digest(payload)
        async with self.lock:
            existing = self.state.read()
            if existing is not None:
                if existing.get("start_request_sha256") == digest and existing.get(
                    "ack"
                ):
                    return dict(existing["ack"])
                ack = failed_ack(
                    "already_started", "this TD already took a start_sandbox"
                )
                self.retire_later(existing.get("sandbox_id"))
                return ack
            sandbox_id = (
                payload.get("sandbox_id") if isinstance(payload, dict) else None
            )
            if not ss.is_uuid4(sandbox_id):
                sandbox_id = None
            try:
                self.state.create(sandbox_id, digest)
            except FileExistsError:
                ack = failed_ack(
                    "already_started", "this TD already took a start_sandbox"
                )
                self.retire_later(None)
                return ack
            return await self._bounded_start(payload, digest, sandbox_id)

    async def _bounded_start(
        self, payload, digest: str, sandbox_id: str | None
    ) -> dict:
        context: dict = {
            "sandbox_id": sandbox_id,
            "storage_mode": None,
            # The failed ack leaves by this time too (SL-07: the TD bounds the whole start).
            "ack_by": self.monotonic() + self.start_deadline,
        }
        work = asyncio.ensure_future(self._start(payload, digest, context))
        deadline = asyncio.ensure_future(self.sleep(self.start_deadline))
        try:
            done, _ = await asyncio.wait(
                {work, deadline}, return_when=asyncio.FIRST_COMPLETED
            )
        except asyncio.CancelledError:
            work.cancel()
            deadline.cancel()
            raise
        if work in done:
            deadline.cancel()
            try:
                return work.result()
            except StartError as exc:
                return await self._fail(
                    exc.code, str(exc), context, getattr(exc, "reason", None)
                )
            except (
                Exception
            ) as exc:  # noqa: BLE001 - every failure acks with a closed code
                logger.exception("sandbox start failed")
                return await self._fail(
                    "session_failed", f"{type(exc).__name__}: {exc}", context
                )
        work.cancel()
        try:
            await work
        except BaseException:  # noqa: BLE001 - the killed step's error is moot
            pass
        return await self._fail(
            "start_deadline",
            f"the start exceeded {int(self.start_deadline)} s",
            context,
        )

    # the start ----------------------------------------------------------------------------

    async def _start(self, payload, digest: str, context: dict) -> dict:
        host = self.host
        measured = load_measured(host.paths.etc_sandbox, host.paths.certs_d)
        shape = measured.shape_for(host.cpus())
        if shape_class(shape) != "isolated":
            raise ClassRefused(
                f"{shape['machine_type']} is a shared shape: its starts are the member's"
            )
        registration = self._registration()
        validate_payload(
            payload,
            server_id=self.server_id,
            registration=registration,
            mirror=measured.mirror,
            platform=measured.platform,
            client_spki_sha256=measured.client_spki_sha256,
            shape=shape,
        )
        sandbox_id = payload["sandbox_id"]
        runtime = payload["runtime"]
        role = payload["role"]
        runner = role == ss.RUNNER_ROLE
        api_endpoint = measured.api_endpoint if runner else None
        context["sandbox_id"] = sandbox_id
        reason = self._provisioned_boot()
        if reason:
            raise ProvisionedBoot(reason)
        container.require_no_unprivileged_userns(host.paths.userns_clone)
        container.require_no_core_dumps(
            host.paths.core_pattern, host.paths.suid_dumpable
        )
        check_platform(shape, dev_root=host.paths.dev_root, cpus=host.cpus())
        enforced_shape = resources.check_shape(host, runtime)
        context["cgroups"] = True
        resources.prepare_cgroups(host, sandbox_id, runtime)
        context["storage_mode"] = runtime["storage"]["mode"]
        await storage.prepare_storage(host, sandbox_id, runtime)
        podman = host.podman(sandbox_id, runtime["storage"]["mode"])
        image = await pull.pull_image(
            podman, payload["image"], measured.mirror, mountinfo=host.paths.mountinfo
        )
        context["netns"] = True
        await network.create_namespace(host, sandbox_id, api_endpoint=api_endpoint)
        masks = container.workload_masks(host.paths.sys_root)
        socket_dir = None
        if runner:
            socket_dir = container.runner_socket_dir(host.paths.run_root, sandbox_id)
            os.mkdir(socket_dir, 0o711)
            os.chmod(socket_dir, 0o711)
        # A variant run's runner (a runner payload with ``sandbox_variant``) runs no OpenShell:
        # its container is the standard runner's and only its session is v5.
        variant = payload.get("sandbox_variant") == ss.OPENSHELL_VARIANT and not runner
        if variant:
            # The OpenShell variant (start payload v4): its driver creates the two containers,
            # read back before the session is signed; no standard container is created.
            readback = await self._start_variant(
                payload, podman, image, measured, masks, context
            )
        else:
            context["container"] = True
            await container.create_container(
                podman,
                sandbox_id,
                image["reference"],
                payload["process"],
                runtime,
                masks,
                runner_socket=socket_dir,
            )
        if variant:
            pass  # read back by _start_variant
        elif runner:
            readback = await container.readback_runner_container(
                podman,
                sandbox_id,
                reference=image["reference"],
                runtime=runtime,
                seccomp_path=host.paths.seccomp,
                socket_dir=socket_dir,
            )
        else:
            readback = await container.readback_container(
                podman,
                sandbox_id,
                reference=image["reference"],
                image_config=image["image_config"],
                process=payload["process"],
                runtime=runtime,
                seccomp_path=host.paths.seccomp,
            )
        enforced = resources.resources_readback(
            host, sandbox_id, runtime, runtime["storage"]["mode"]
        )
        await network.readback_namespace(host, sandbox_id, api_endpoint=api_endpoint)
        installed = {
            "task_image": {
                key: image[key]
                for key in ("mirror", "repository", "manifest_digest", "platform")
            }
            | {"mirror_ca_sha256": measured.mirror_ca_sha256},
            "effective": readback["effective"],
            "runtime_policy_sha256": ss.canonical_sha256(runtime),
            "storage_mode": enforced["storage"]["mode"],
            "tmpfs_bytes": enforced["storage"]["tmpfs_bytes"],
            "posture": readback["posture"],
            "plan": payload["egress_plan"],
            "dns_upstreams": measured.dns_upstreams,
            "platform_endpoints_sha256": measured.platform_endpoints_sha256,
            "ca_bundle_sha256": measured.ca_bundle_sha256,
            "egress_service_sha256": measured.egress_service_sha256,
            "platform": {
                **shape,
                "mem_total_bytes": enforced_shape["mem_total_bytes"],
            },
            "resources": enforced,
            "clocksource": read_clocksource(host),
        }
        if runner:
            installed["api_endpoint"] = api_endpoint
            installed["argv"] = readback["argv"]
        if variant:
            installed["openshell"] = readback["openshell"]
        session, signature, credentials = self._session(payload, installed)
        listen_host = await launch.member_address(host, measured.mirror_host)
        credentials["sandboxd.json"] = launch.launch_config(
            sandbox_id, listen_host, runtime["storage"]["mode"]
        )
        # A variant run's runner: its relay handover, made in TD memory, reaches only its
        # sandboxd's credentials and then the runner over SL-19.
        relay = runner and "sandbox_variant" in payload
        if relay:
            root_key, self._relay_root_key = self._relay_root_key, None
            try:
                credentials[launch.RELAY_CREDENTIAL] = relay_handover(
                    session, listen_host, root_key
                )
            finally:
                del root_key  # the root signed its one leaf
        creds_dir = host.paths.creds_dir(sandbox_id)
        context["units"] = True
        try:
            launch.stage_credentials(
                creds_dir, credentials, role, keyed=variant, relay=relay
            )
            if runner or variant:
                context["dropin"] = True
                await launch.install_runner_dropin(host, sandbox_id, relay=relay)
            await launch.start_sandboxd(host, sandbox_id)
        finally:
            launch.remove_credentials(creds_dir)
            self._keys = None
            self._release = None
            self._relay_root_key = None
            credentials.clear()
        await launch.start_egress(host, sandbox_id, role)
        await self._probe(payload["egress_plan"], measured, context)
        session_digest = ss.session_sha256(session)
        ack = ok_ack(digest, session_digest)
        self.state.update(state="bootstrap", ack=ack, sandbox_id=sandbox_id)
        logger.info("sandbox %s started (session %s)", sandbox_id, session_digest)
        return ack

    def _registration(self) -> dict:
        return load_registration(self.host, self.server_id)

    def _provisioned_boot(self) -> str | None:
        return provisioned_boot_reason(
            self._provisioned_boot_reason,
            self.provision_sentinel_path,
            self.owner_ssh_user,
        )

    def _session(self, payload: Mapping[str, Any], installed: Mapping[str, Any]):
        self._keys = self.keys_factory()
        runner = payload["role"] == ss.RUNNER_ROLE
        variant = "openshell" in installed
        # R exists only in role runner and the OpenShell variant (its key-release key, the
        # one the client seals provider credentials to): no other start calls the factory.
        self._release = self.release_factory() if runner or variant else None
        # A variant run's runner makes its relay root before its session is
        # signed (the session names it).
        if runner and "sandbox_variant" in payload:
            self._relay_root_key = ec.generate_private_key(ec.SECP256R1())
        return sign_sandbox_session(
            self.host,
            payload,
            installed,
            self._keys,
            boundary=ss.ISOLATED_BOUNDARY,
            release=self._release,
            openshell=installed.get("openshell"),
            relay_root_key=self._relay_root_key,
        )

    async def _start_variant(
        self,
        payload: Mapping[str, Any],
        podman,
        image: Mapping[str, Any],
        measured: MeasuredConfig,
        masks,
        context: dict,
    ) -> dict:
        """The OpenShell variant in place of the standard container (``openshell.lifecycle``):
        its Podman service and gateway in the egress netns, the sandbox created with an inert
        command, both containers read back. Returns ``{posture, effective, openshell}``.
        """
        from .openshell import agent as openshell_agent
        from .openshell import lifecycle

        host = self.host
        effects = openshell_agent.TdEffects(
            host, payload["sandbox_id"], payload["runtime"]["storage"]["mode"], podman
        )
        lay, paths, drivers = openshell_agent.drivers(effects)
        context["openshell"] = (lay, drivers)
        inputs = openshell_agent.inputs(
            payload,
            key=payload["sandbox_id"],
            platform=measured.platform,
            image=image,
            mask_args=masks,
            own_store_root=podman.paths.root,
            paths=paths,
            seccomp_path=host.paths.seccomp,
            run_root=host.paths.run_root,
        )
        state, block, posture = await lifecycle.start(inputs, drivers)
        context["openshell"] = (lay, drivers, state)
        openshell_agent.write_state(state)
        uid, gid = block["workload"]["uid"], block["workload"]["gid"]
        return {
            "posture": posture,
            "effective": openshell_agent.effective_process(
                image["image_config"], payload["process"], uid, gid
            ),
            "openshell": block,
        }

    async def _probe(
        self,
        plan: Mapping[str, Any],
        measured: MeasuredConfig,
        context: Mapping[str, Any],
    ) -> None:
        """The DoT probe, retried within its budget and ending before the failure path's
        cleanup bound ahead of the ack (``probe_until``)."""
        await dot_probe_plan(
            self.dot_probe,
            plan,
            measured,
            sleep=self.sleep,
            monotonic=self.monotonic,
            until=probe_until(context["ack_by"], self.cleanup_bound),
        )

    # failure and retirement -----------------------------------------------------------------

    async def _fail(
        self, code: str, message: str, context: dict, reason: str | None = None
    ) -> dict:
        self._keys = None
        self._release = None
        self._relay_root_key = None
        ack = failed_ack(code, message, reason)
        cleanup = asyncio.ensure_future(self._bounded_cleanup(context))
        try:
            # The cleanup runs before the ack only within what is left of the start deadline;
            # past it, it continues and the power-off waits for it.
            remaining = context.get("ack_by", float("inf")) - self.monotonic()
            if remaining > 0:
                timer = asyncio.ensure_future(self.sleep(remaining))
                try:
                    await asyncio.wait(
                        {cleanup, timer}, return_when=asyncio.FIRST_COMPLETED
                    )
                finally:
                    timer.cancel()
        finally:
            try:
                self.state.update(state="failed", ack=ack, failure={"code": code})
            except (OSError, ValueError):
                logger.exception("the sandbox state file could not record the failure")
            logger.warning("sandbox start failed: %s %s", code, message)
            self.retire_later(
                context.get("sandbox_id"), stop_first=False, after=cleanup
            )
        return ack

    async def _bounded_cleanup(self, context: Mapping[str, Any]) -> None:
        try:
            await asyncio.wait_for(self.cleanup(context), self.cleanup_bound)
        except Exception:  # noqa: BLE001 - the failure is recorded regardless
            logger.exception("the sandbox cleanup did not complete")

    async def cleanup(self, context: Mapping[str, Any]) -> None:
        """Remove whatever the start created: best effort, each step independent (a step that
        raises or times out is logged and the next one runs)."""
        host = self.host
        sandbox_id = context.get("sandbox_id")
        if not sandbox_id:
            return
        mode = context.get("storage_mode")
        steps: list[tuple[str, Callable[[], Awaitable[None] | None]]] = []
        if context.get("units"):
            steps.append(("units", lambda: launch.stop_units(host, sandbox_id)))
            steps.append(
                (
                    "credentials",
                    lambda: launch.remove_credentials(host.paths.creds_dir(sandbox_id)),
                )
            )
        if context.get("dropin"):
            steps.append(
                ("dropin", lambda: launch.remove_runner_dropin(host, sandbox_id))
            )
        if context.get("openshell"):
            from .openshell import lifecycle

            lay_drivers = context["openshell"]
            drivers = lay_drivers[1]
            state = (
                lay_drivers[2]
                if len(lay_drivers) > 2
                else lifecycle.VariantState(
                    layout=lay_drivers[0], compiled=None  # type: ignore[arg-type]
                )
            )
            steps.append(
                (
                    "openshell",
                    lambda: lifecycle.teardown(
                        state, cli=drivers.cli, systemctl=drivers.systemctl
                    ),
                )
            )
        if context.get("container") and mode:
            steps.append(
                (
                    "container",
                    lambda: container.remove_container(
                        host.podman(sandbox_id, mode), sandbox_id
                    ),
                )
            )
        if context.get("netns"):
            steps.append(("netns", lambda: network.remove_namespace(host, sandbox_id)))
        if mode:
            steps.append(
                ("storage", lambda: storage.remove_storage(host, sandbox_id, mode))
            )
        if context.get("cgroups"):
            steps.append(
                ("cgroups", lambda: resources.remove_cgroups(host, sandbox_id))
            )
        for name, step in steps:
            try:
                result = step()
                if asyncio.iscoroutine(result):
                    await result
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - every later step still runs
                logger.exception("sandbox cleanup step %s failed", name)

    def retire_later(
        self,
        sandbox_id: str | None,
        *,
        stop_first: bool = True,
        after: asyncio.Future | None = None,
    ) -> None:
        """Power off once, ``FAILURE_POWEROFF_DELAY_SECONDS`` after the ack and not before
        ``after`` (a failed start's bounded cleanup) has ended (stopping sandboxd first when it
        may run, so it signs its ``monitor_lost`` close)."""
        if self.poweroff_requested:
            return
        self.poweroff_requested = True
        task = asyncio.ensure_future(self._retire(sandbox_id, stop_first, after))
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    async def _retire(
        self,
        sandbox_id: str | None,
        stop_first: bool,
        after: asyncio.Future | None = None,
    ) -> None:
        await self.sleep(FAILURE_POWEROFF_DELAY_SECONDS)
        if after is not None:
            await asyncio.wait({after})
        if stop_first and sandbox_id:
            await launch.stop_sandboxd_bounded(
                self.host, sandbox_id, sleep=self.sleep, monotonic=self.monotonic
            )
        await launch.request_poweroff(self.host)

    async def drain(self) -> None:
        """Tests: wait for the background retirement."""
        while self._background:
            await asyncio.gather(*list(self._background), return_exceptions=True)
