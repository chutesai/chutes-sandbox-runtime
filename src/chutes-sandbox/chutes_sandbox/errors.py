"""The closed SL-07 failure codes of ``start_sandbox`` and the shared member's commands; each step
raises the code it owns.

The first twelve are the isolated start's (``tests/fixtures/sandbox_start_v1.json``). A shared
member adds five, and the contract of all seventeen is
``tests/fixtures/sandbox_start_v4.json``:

* ``class_refused``: a ``claim_member`` on an isolated shape; a ``start_sandbox`` whose boundary
  mode is not the shape's class (``isolated`` on a shared shape, claimed or not, or
  ``shared_vm`` on an isolated shape); on a shared shape, a start with role ``runner`` or with a
  slot class the shape does not offer;
* ``member_not_claimed``: a shared start before a successful claim;
* ``already_claimed``: a second ``claim_member``;
* ``domain_mismatch``: a shared start whose trust domain is not the member's;
* ``slot_unavailable``: a slot that cannot be opened, with a closed ``reason``
  (``SLOT_UNAVAILABLE_REASONS``): its index is live or quarantined, its class does not fit the
  free CPUs, memory or disk, or the member image store cannot take the image
  (``image_store_full``) or, on a member whose lower-layer mode is ``per_slot_copy``, the image
  does not fit the slot class (``image_exceeds_slot_class``, the agent's side of the API's image
  size rule), or its per-slot copy reached the slot's quota at ``podman create``
  (``image_too_many_files``: the size rule holds the image's bytes, so it is the copy's files, or
  the blocks its many files take; the agent's side of the API's file count rule, for an image
  whose file count the API did not know). On an ``idmapped_shared`` member the size rule keeps
  only its writable part (512 MiB within the class's quota) and no copy is made.

``ss.SL07_FAILURE_CODES`` adds ``runtime_refused``: a gVisor claim on a
trust domain other than a direct one, or on an image without the measured runtime file (or one
that does not check); a ``start_sandbox`` whose payload names another runtime than its member's
(an absent ``oci_runtime`` names runc). A claim on an isolated shape stays ``class_refused``, gVisor
or not. sandbox-api maps it to ``sandbox_start_failed`` with ``details.td_code``.

Nothing is appended to the member's ledger for any of these refusals.
"""

from __future__ import annotations

ISOLATED_FAILURE_CODES = (
    "already_started",
    "provisioned_boot",
    "body_invalid",
    "image_pull_failed",
    "digest_mismatch",
    "resources_failed",
    "storage_failed",
    "namespace_failed",
    "readback_mismatch",
    "dns_unavailable_at_start",
    "session_failed",
    "start_deadline",
)
# The shared member's five codes.
SHARED_FAILURE_CODES = (
    "class_refused",
    "member_not_claimed",
    "already_claimed",
    "domain_mismatch",
    "slot_unavailable",
)
# The gVisor runtime's refusal.
RUNTIME_FAILURE_CODES = ("runtime_refused",)
FAILURE_CODES = ISOLATED_FAILURE_CODES + SHARED_FAILURE_CODES + RUNTIME_FAILURE_CODES
# The closed reasons of ``slot_unavailable``. The slot table's (``chutes_sandbox.member``)
# first, then the member image store's and the per-slot copy's.
SLOT_UNAVAILABLE_REASONS = (
    "slot_live",
    "slot_quarantined",
    "cpu_unavailable",
    "memory_unavailable",
    "disk_unavailable",
    "image_store_full",
    "image_exceeds_slot_class",
    "image_too_many_files",
)


class StartError(RuntimeError):
    """A start failure carrying one SL-07 code."""

    code = "session_failed"
    reason: str | None = None

    def __init__(self, message: str = "", *, code: str | None = None):
        super().__init__(message or self.__class__.__name__)
        if code is not None:
            if code not in FAILURE_CODES:
                raise AssertionError(f"unknown start failure code {code!r}")
            self.code = code


class BodyInvalid(StartError):
    code = "body_invalid"


class ProvisionedBoot(StartError):
    code = "provisioned_boot"


class ImagePullFailed(StartError):
    code = "image_pull_failed"


class DigestMismatch(StartError):
    code = "digest_mismatch"


class ResourcesFailed(StartError):
    code = "resources_failed"


class StorageFailed(StartError):
    code = "storage_failed"


class NamespaceFailed(StartError):
    code = "namespace_failed"


class ReadbackMismatch(StartError):
    code = "readback_mismatch"


class DnsUnavailable(StartError):
    code = "dns_unavailable_at_start"


class SessionFailed(StartError):
    code = "session_failed"
    # A ``podman create`` refused at its storage quota: EDQUOT ("disk quota exceeded") anywhere
    # in podman's whole stderr, read before the message is cut to its first 300 characters
    # (``container.create_container``; ``member.copy_refusal`` names it).
    quota_exceeded = False


class StartDeadline(StartError):
    code = "start_deadline"


class ClassRefused(StartError):
    """The command does not fit the shape's class."""

    code = "class_refused"


class MemberNotClaimed(StartError):
    code = "member_not_claimed"


class AlreadyClaimed(StartError):
    code = "already_claimed"


class DomainMismatch(StartError):
    code = "domain_mismatch"


class SlotUnavailable(StartError):
    """A shared member's slot cannot be opened (``details.reason``)."""

    code = "slot_unavailable"

    def __init__(self, reason: str, message: str = ""):
        if reason not in SLOT_UNAVAILABLE_REASONS:
            raise AssertionError(f"unknown slot_unavailable reason {reason!r}")
        super().__init__(message or reason)
        self.reason = reason


class RuntimeRefused(StartError):
    """A claim or start whose container runtime the member cannot run (the module
    docstring)."""

    code = "runtime_refused"
