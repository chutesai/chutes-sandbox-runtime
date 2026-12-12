"""The metadata-server attempts, blocked at the name-service source.

**What made them.** A test host's fence log held 37 ``ip_destination`` denials to
``169.254.169.254:80`` from a process in the egress netns, in four bursts that coincide with the
per-sandbox Podman service's container lifecycle (the three sandbox creates and the grader's
create and start, ``podman[4432]``'s journal), never with gateway-only work (execs, policy
loads). OpenShell's own code has no metadata-server client (v0.1.9, and v0.1.10 the same): the
tag sources name ``169.254.169.254`` only in their deny lists and tests. That host ran
GCE's stock Ubuntu 26.04 image with OS Login on, whose ``google-compute-engine-oslogin`` package
puts its NSS modules into ``/etc/nsswitch.conf`` (``passwd``/``group``: ``files cache_oslogin
oslogin``):
any lookup ``files`` cannot answer (the agent uid 1000 and the mapped 200000+ range had no
account there) is asked of ``http://169.254.169.254/computeMetadata/v1/oslogin/``. A process
that resolves such an id in the egress netns (the Podman service and the programs it runs) dials
the metadata server, which our broker refuses. A reproduction (a throwaway ``ubuntu:26.04``
container with the member's Podman 5.7.0 and the GCE package, no cloud, no OpenShell binary; a
logger owning ``169.254.169.254:80`` inside an egress-like netns, the service under ``strace``)
runs the driver's lifecycle twice. Under the GCE
image's NSS the service itself (``podman system service``) asked
``GET /computeMetadata/v1/oslogin/users?uid=1000`` at each start of a container running as the
agent uid (the supervisor-like one in the host user namespace and the uid-mapped workload-like
one), and its ``storage-untar`` re-exec asked ``users?username=storage`` at the ``commit``: the
four bursts (creates and starts, and the grader's commit). Under the member image's NSS
(``files systemd``) the same lifecycle made no attempt at all.

**The block at the source.** The member image carries no Google guest package and its measured
``nsswitch.conf`` answers accounts from ``files`` and ``systemd`` only (``systemd``'s userdb is a
local socket). The variant refuses any other source where a lookup could leave the TD:

* the role asserts it at build (no Google guest or OS Login package, no ``libnss_oslogin*``,
  ``libnss_cache_oslogin*``, ``libnss_ldap*``, ``libnss_sss*``, ``libnss_nis*``, ``libnss_winbind*``
  module, these databases' sources within ``ALLOWED_SOURCES`` and no ``hesiod`` source in any
  database: glibc's own hesiod module, part of libc6, resolves through DNS);
* the agent checks the TD's ``nsswitch.conf`` and library directories again before it starts a
  sandbox's Podman service or gateway (``check``), and the start fails
  (``sandbox_start_failed``, reason ``openshell_metadata_source``) otherwise;
* the supervisor image's own ``/etc/nsswitch.conf`` is files only (``images``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

# The account databases and the sources a lookup may use: files and systemd's local userdb.
# ``initgroups`` (a user's supplementary groups, ``getgrouplist``) is an account lookup too; absent,
# glibc takes ``group``'s sources.
ACCOUNT_DATABASES = ("passwd", "group", "shadow", "gshadow", "initgroups")
ALLOWED_SOURCES = ("files", "systemd")
# hosts: files, then DNS through the TD's (or the netns's) own resolver.
HOST_SOURCES = ("files", "dns")
# Refused in every database line, a superseded duplicate line included: glibc's hesiod module
# answers through DNS (``resolv.conf``), so a lookup would leave the process as queries naming it.
REFUSED_SOURCES = ("hesiod",)
# Not ``libnss_hesiod``: glibc's own hesiod module ships in libc6 (``libnss_hesiod.so.2``, and
# libc6-dev's ``.so`` link) on every Ubuntu image, the member's base included, and is inert unless
# ``nsswitch.conf`` names ``hesiod``, which ``check_nsswitch`` refuses in every database
# (``REFUSED_SOURCES``). ``nis`` is not refused as a source: the stock
# ``netgroup: nis`` line names it, and its module (``libnss_nis``) is refused here.
NETWORK_MODULE_PREFIXES = (
    "libnss_oslogin",
    "libnss_cache_oslogin",
    "libnss_ldap",
    "libnss_sss",
    "libnss_nis",
    "libnss_winbind",
    "libnss_extrausers",
)
FORBIDDEN_PACKAGES = (
    "google-compute-engine",
    "google-compute-engine-oslogin",
    "google-guest-agent",
    "google-osconfig-agent",
    "libnss-ldap",
    "libnss-ldapd",
    "libnss-sss",
    "libnss-nis",
    "libnss-winbind",
)
# Every directory the loader's cache may name: google-compute-engine-oslogin installs its modules
# in /usr/lib (the reproduction found /usr/lib/libnss_oslogin.so.2 and libnss_cache_oslogin.so.2).
LIBRARY_DIRS = (
    Path("/lib"),
    Path("/usr/lib"),
    Path("/lib/x86_64-linux-gnu"),
    Path("/usr/lib/x86_64-linux-gnu"),
    Path("/lib64"),
    Path("/usr/lib64"),
    Path("/usr/local/lib"),
)
REASON = "openshell_metadata_source"


class MetadataSource(RuntimeError):
    """A name-service source that could ask a network service (the metadata server) is present."""

    reason = REASON


def source_lines(nsswitch: str) -> list:
    """``[(database, [source, ...])]``, every line of an ``nsswitch.conf`` in order; actions
    (``[...]``) are dropped."""
    out: list = []
    for raw in nsswitch.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        database, _, rest = line.partition(":")
        names = []
        for token in rest.split():
            if token.startswith("[") or token.endswith("]"):
                continue
            names.append(token)
        out.append((database.strip(), names))
    return out


def sources(nsswitch: str) -> dict:
    """``{database: [source, ...]}`` of an ``nsswitch.conf``: a database's last line, as glibc
    takes it."""
    return dict(source_lines(nsswitch))


def check_nsswitch(nsswitch: str) -> None:
    for database, names in source_lines(nsswitch):
        refused = [name for name in names if name in REFUSED_SOURCES]
        if refused:
            raise MetadataSource(
                f"nsswitch {database}: the sources {refused} resolve through DNS"
            )
    table = sources(nsswitch)
    for database in ACCOUNT_DATABASES:
        extra = [
            name for name in table.get(database, []) if name not in ALLOWED_SOURCES
        ]
        if extra:
            raise MetadataSource(
                f"nsswitch {database}: the sources {extra} could leave the TD"
            )
    extra = [name for name in table.get("hosts", []) if name not in HOST_SOURCES]
    if extra:
        raise MetadataSource(
            f"nsswitch hosts: the sources {extra} are not files or dns"
        )


def network_modules(directories: Iterable[Path] = LIBRARY_DIRS) -> list:
    found: list = []
    for directory in directories:
        try:
            entries = sorted(directory.iterdir())
        except OSError:
            continue
        found.extend(
            str(entry)
            for entry in entries
            if entry.name.startswith(NETWORK_MODULE_PREFIXES)
        )
    return found


def check(
    nsswitch_path: Path = Path("/etc/nsswitch.conf"),
    directories: Iterable[Path] = LIBRARY_DIRS,
) -> None:
    """The TD's name service before a sandbox's Podman service and gateway start."""
    try:
        text = nsswitch_path.read_text("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise MetadataSource(f"{nsswitch_path} is unreadable: {exc}") from exc
    check_nsswitch(text)
    modules = network_modules(directories)
    if modules:
        raise MetadataSource(f"network name-service modules are installed: {modules}")
