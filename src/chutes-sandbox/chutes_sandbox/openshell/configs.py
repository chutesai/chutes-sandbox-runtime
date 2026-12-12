"""The per-sandbox configuration files of the variant.

* the Podman service's ``CONTAINERS_CONF_OVERRIDE``: our workload seccomp profile as the default,
  no default capabilities or sysctls, the runtime policy's pids limit, k8s-file logs bounded at
  64 MiB (the supervisor's stderr is the OCSF source), the cgroupfs manager and the store's own
  ``tmp_dir`` (as every podman of a sandbox: sandboxd's direct ``podman cp`` and the grade
  handoff's ``commit`` share the service's libpod database, which refuses a process whose
  static directories differ) and one hooks directory;
* its ``CONTAINERS_STORAGE_CONF``: its own graph root and run root on the sandbox's storage, with
  the sandbox's OpenShell image store (``Layout.image_store``: the image's measured archives,
  loaded and checked at the start) and the sandbox's own store (the verified task image) as
  read-only additional image stores, so it pulls nothing;
* the precreate hook (``hook.py``) and its per-sandbox config (the masks, the app CPUs and the
  limits);
* the gateway's TOML: mTLS and ``gateway_jwt``, never unauthenticated users, the operator mTLS
  role off, the OCSF file without rotation, OTLP to sandboxd's loopback sink, the Podman driver
  pointed at the service with ``host_gateway_ip`` 127.0.0.1, our uid map, the pinned local images
  and no pulls, and for a hosted agent the relay issuer as the supervisor's additional CA bundle.

The digests the session names: ``podman_conf_sha256`` (the override's bytes), ``hooks_sha256``
(the canonical list of the hook files: the hook JSON, the hook program and its config),
``gateway_config_sha256`` (the TOML's bytes) and each exported file's own
digest: ``storage_conf_sha256``, ``hook_json_sha256``, ``hook_config_sha256`` and
``hook_program_sha256``.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import layout as layout_module
from .layout import Layout

SECCOMP_PROFILE = Path("/etc/chutes-agent/workload-seccomp.json")


def _quote(value: str) -> str:
    if any(char in value for char in '"\\\n\r\t') or not value.isprintable():
        raise ValueError(f"a configuration value {value!r} is not plain")
    return f'"{value}"'


def _list(values: Sequence[str]) -> str:
    return "[" + ", ".join(_quote(value) for value in values) + "]"


def containers_conf(
    lay: Layout,
    *,
    pids_max: int,
    tmpdir: Path,
    seccomp_profile: Path = SECCOMP_PROFILE,
) -> bytes:
    if type(pids_max) is not int or pids_max < 1:
        raise ValueError("pids_max is a positive integer")
    text = (
        "# chutes-sandbox OpenShell variant: the per-sandbox Podman service's override\n"
        "[containers]\n"
        f"seccomp_profile = {_quote(str(seccomp_profile))}\n"
        "default_capabilities = []\n"
        "default_sysctls = []\n"
        f"pids_limit = {pids_max}\n"
        'log_driver = "k8s-file"\n'
        f"log_size_max = {layout_module.LOG_SIZE_MAX}\n"
        "\n[engine]\n"
        'cgroup_manager = "cgroupfs"\n'
        f"tmp_dir = {_quote(str(tmpdir))}\n"
        f"hooks_dir = {_list([str(lay.hooks_dir)])}\n"
    )
    return text.encode("ascii")


def storage_conf(
    *, graphroot: Path, runroot: Path, image_stores: Sequence[Path]
) -> bytes:
    text = (
        "# chutes-sandbox OpenShell variant: the per-sandbox Podman service's storage\n"
        "[storage]\n"
        'driver = "overlay"\n'
        f"graphroot = {_quote(str(graphroot))}\n"
        f"runroot = {_quote(str(runroot))}\n"
        "\n[storage.options]\n"
        f"additionalimagestores = {_list([str(path) for path in image_stores])}\n"
        "\n[storage.options.overlay]\n"
        'mountopt = "nodev"\n'
    )
    return text.encode("ascii")


def hook_config(
    *,
    masks: Sequence[str],
    tmpfs_masks: Sequence[str],
    cpuset: str,
    workload_memory: int,
    supervisor: Mapping[str, int],
    cgroup_parent: str | None = None,
) -> bytes:
    return json.dumps(
        {
            "cgroup_parent": cgroup_parent,
            "masks": list(masks),
            "supervisor": {
                "cpu_millis": supervisor["cpu_millis"],
                "memory_bytes": supervisor["memory_bytes"],
                "pids_max": supervisor["pids_max"],
            },
            "tmpfs_masks": list(tmpfs_masks),
            "workload": {"cpuset": cpuset, "memory_bytes": workload_memory},
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def hook_json(lay: Layout, *, program: Path = layout_module.HOOK_PROGRAM) -> bytes:
    return json.dumps(
        {
            "version": "1.0.0",
            "hook": {
                "path": str(layout_module.HOOK_PYTHON),
                "args": ["python3", "-I", "-B", str(program), str(lay.hook_config)],
            },
            "when": {"always": True},
            "stages": ["precreate"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def split_masks(mask_args: Sequence[str]) -> tuple:
    """``chutes_agent.workload_masks`` arguments as ``(colon-free paths, tmpfs paths)``, the
    colon-free ones with the variant's TEE device sysfs masks (``layout.TEE_SYSFS_MASKS``).
    """
    masks: list = []
    tmpfs: list = []
    for argument in mask_args:
        if argument.startswith("--security-opt=mask="):
            masks.extend(argument[len("--security-opt=mask=") :].split(":"))
        elif argument.startswith("--mount=type=tmpfs,destination="):
            destination = argument[len("--mount=type=tmpfs,destination=") :].split(",")[
                0
            ]
            tmpfs.append(destination)
        else:
            raise ValueError(f"an unknown mask argument {argument!r}")
    masks.extend(layout_module.TEE_SYSFS_MASKS)
    return sorted(set(masks)), sorted(set(tmpfs))


def gateway_toml(
    lay: Layout,
    *,
    supervisor_image: str,
    runtime_image: str,
    pids_max: int,
    relay_ca: bool = False,
) -> bytes:
    """The gateway TOML with our values; the
    driver's ``sandbox_pids_limit`` is the runtime policy's ``pids_max``."""
    if type(pids_max) is not int or pids_max < 1:
        raise ValueError("pids_max is a positive integer")
    tls = lay.gateway_tls
    endpoint = lay.gateway_endpoint
    lines = [
        "# chutes-sandbox OpenShell variant: the TD-local gateway of one sandbox",
        "[openshell]",
        "version = 2",
        "",
        "[openshell.gateway]",
        f"name = {_quote(layout_module.GATEWAY_NAME)}",
        f'bind_address = "127.0.0.1:{layout_module.GATEWAY_PORT}"',
        'compute_driver = "podman"',
        'log_level = "info"',
        f"guest_tls_ca = {_quote(str(tls / 'ca.crt'))}",
        "",
        "[openshell.gateway.tls]",
        f"cert_path = {_quote(str(tls / 'server' / 'tls.crt'))}",
        f"key_path = {_quote(str(tls / 'server' / 'tls.key'))}",
        f"client_ca_path = {_quote(str(tls / 'ca.crt'))}",
        "",
        "[openshell.gateway.gateway_jwt]",
        f"signing_key_path = {_quote(str(tls / 'jwt' / 'signing.pem'))}",
        f"public_key_path = {_quote(str(tls / 'jwt' / 'public.pem'))}",
        f"kid_path = {_quote(str(tls / 'jwt' / 'kid'))}",
        f"gateway_id = {_quote(layout_module.GATEWAY_NAME)}",
        "",
        "[openshell.gateway.auth]",
        "allow_unauthenticated_users = false",
        "",
        "[openshell.gateway.mtls_auth]",
        "enabled = true",
        "operator_enabled = false",
        "",
        "[openshell.gateway.ocsf_log]",
        f"path = {_quote(str(lay.gateway_ocsf))}",
        'rotation = "never"',
        "",
        "[openshell.gateway.otlp]",
        f'endpoint = "http://127.0.0.1:{layout_module.OTLP_PORT}"',
        'protocol = "http/protobuf"',
        f'service_name = "{layout_module.GATEWAY_NAME}-gateway"',
        "",
        "[openshell.gateway.otlp.agent]",
        "enabled = true",
        "",
    ]
    if relay_ca:
        lines += [
            "[openshell.supervisor.network]",
            f"additional_ca_bundle = {_quote(str(lay.relay_ca))}",
            "",
        ]
    lines += [
        "[openshell.drivers.podman]",
        f"socket_path = {_quote(str(lay.podman_socket))}",
        f"supervisor_image = {_quote(supervisor_image)}",
        f"sandbox_runtime_image = {_quote(runtime_image)}",
        'image_pull_policy = "never"',
        f"grpc_endpoint = {_quote(endpoint)}",
        'host_gateway_ip = "127.0.0.1"',
        'userns = "private"',
        f"uidmap = {_list([layout_module.WORKLOAD_UID_MAP])}",
        f"gidmap = {_list([layout_module.WORKLOAD_UID_MAP])}",
        f"sandbox_pids_limit = {pids_max}",
        "",
    ]
    return "\n".join(lines).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hooks_sha256(files: Mapping[str, bytes]) -> str:
    """The canonical list of the hook files: ``[{name, sha256}]`` sorted by name."""
    listing = [
        {"name": name, "sha256": sha256_hex(data)}
        for name, data in sorted(files.items())
    ]
    return sha256_hex(
        json.dumps(listing, sort_keys=True, separators=(",", ":")).encode("ascii")
    )


def write_private(
    path: Path, data: bytes, mode: int = 0o600, *, group: int | None = None
) -> None:
    """``data`` at ``path`` (written beside it, then renamed), root's with ``mode``; ``group``
    (the CLI's, for a file it reads) set before the rename."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.tmp")
    with open(temporary, "wb") as handle:
        handle.write(data)
    temporary.chmod(mode)
    if group is not None:
        os.chown(temporary, -1, group)
    temporary.replace(path)


def render(
    lay: Layout,
    *,
    pids_max: int,
    graphroot: Path,
    runroot: Path,
    tmpdir: Path,
    image_stores: Sequence[Path],
    mask_args: Sequence[str],
    cpuset: str,
    workload_memory: int,
    supervisor_image: str,
    runtime_image: str,
    relay_ca: bool,
    hook_program: Path = layout_module.HOOK_PROGRAM,
) -> dict[str, Any]:
    """Write every configuration file of the sandbox and return their digests."""
    masks, tmpfs = split_masks(mask_args)
    files = {
        lay.containers_conf: containers_conf(lay, pids_max=pids_max, tmpdir=tmpdir),
        lay.storage_conf: storage_conf(
            graphroot=graphroot, runroot=runroot, image_stores=image_stores
        ),
        lay.hook_config: hook_config(
            masks=masks,
            tmpfs_masks=tmpfs,
            cpuset=cpuset,
            workload_memory=workload_memory,
            supervisor=layout_module.SUPERVISOR_RESOURCES,
        ),
        lay.hook_json: hook_json(lay, program=hook_program),
        lay.gateway_toml: gateway_toml(
            lay,
            supervisor_image=supervisor_image,
            runtime_image=runtime_image,
            pids_max=pids_max,
            relay_ca=relay_ca,
        ),
    }
    for path, data in files.items():
        write_private(path, data, 0o644 if path.parent == lay.hooks_dir else 0o600)
    program = Path(hook_program).read_bytes()
    return {
        "podman_conf_sha256": sha256_hex(files[lay.containers_conf]),
        "gateway_config_sha256": sha256_hex(files[lay.gateway_toml]),
        # Every exported file named by its own digest.
        "storage_conf_sha256": sha256_hex(files[lay.storage_conf]),
        "hook_json_sha256": sha256_hex(files[lay.hook_json]),
        "hook_config_sha256": sha256_hex(files[lay.hook_config]),
        "hook_program_sha256": sha256_hex(program),
        "hooks_sha256": hooks_sha256(
            {
                lay.hook_json.name: files[lay.hook_json],
                lay.hook_config.name: files[lay.hook_config],
                Path(hook_program).name: program,
            }
        ),
        "files": {str(path): sha256_hex(data) for path, data in files.items()},
    }
