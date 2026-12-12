"""sandboxd's self-check over the TEE guest devices and the TDX RTMR sysfs directory, and the
isolation dict it returns for the signed ``open`` record. Each TPM node is judged
together with its sysfs class entry (the vTPM's PCRs).

Each device node is ``absent`` (``lstat`` raises ``FileNotFoundError``), ``hidden`` (a character
node 0:0, or an open that fails EACCES, EPERM, ENXIO or ENODEV) or visible, which refuses the
start. The device paths are re-rooted under a fake ``/``; systemd's own inaccessible nodes are
used where the host has them.
"""

from __future__ import annotations

import errno
import functools
import os
import socket
import stat
from pathlib import Path

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import __main__ as sandboxd_main
from chutes_sandboxd import config as sandboxd_config
from chutes_sandboxd.config import LaunchError

DEVICES = ("/dev/sev-guest", "/dev/tdx_guest", "/dev/tpm0", "/dev/tpmrm0")
TDX_DIR = "/sys/class/misc/tdx_guest"
SYSTEMD_INACCESSIBLE = Path("/run/systemd/inaccessible")


@pytest.fixture(autouse=True)
def _main_keeps_the_test_process_capabilities(monkeypatch):
    """``main`` drops CAP_SYS_RESOURCE from its own process (the slot quota's rule);
    here that process is pytest's, so the drop is skipped (``test_capabilities`` covers it, and
    ``main``'s refusal)."""
    from chutes_sandboxd import __main__ as sandboxd_main

    monkeypatch.setattr(sandboxd_main, "drop_sys_resource", lambda: {})


def _node(root: Path, path: str) -> Path:
    node = root / path.lstrip("/")
    node.parent.mkdir(parents=True, exist_ok=True)
    return node


def _socket_node(node: Path, monkeypatch) -> None:
    """An AF_UNIX socket node, as systemd mounts where it cannot create its 0:0 node (bound
    from its directory: AF_UNIX paths are short)."""
    node.parent.mkdir(parents=True, exist_ok=True)
    with monkeypatch.context() as patch:
        patch.chdir(node.parent)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.bind(node.name)


def _check(tmp_path: Path, root: Path) -> dict:
    return sandboxd_config.self_check(
        tmp_path / "server.key", tmp_path / "tsm", root=root
    )


def _open_fds() -> set[str]:
    return set(os.listdir("/proc/self/fd"))


def test_the_device_paths_are_the_specs():
    """The self-check covers the shared module's tuple; sandboxd keeps no copy of its own."""
    assert ss.ISOLATION_DEVICE_PATHS == DEVICES
    assert not hasattr(sandboxd_config, "ISOLATION_DEVICE_PATHS")
    assert sandboxd_config.TDX_MEASUREMENTS_PATH == TDX_DIR


def test_absent_devices_and_directory_give_the_dict(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    assert _check(tmp_path, root) == {
        "boot_key": "hidden",
        "configfs": "hidden",
        "devices": {path: "absent" for path in DEVICES},
        "tdx_measurements": "absent",
    }


def test_a_0_0_character_node_is_hidden_without_an_open(tmp_path, monkeypatch):
    """systemd's inaccessible character node: ``st_rdev == makedev(0, 0)`` is enough, and the
    node is never opened (the host cannot mknod one; lstat is answered for that path only).
    """
    node = _node(tmp_path, "/dev/tpm0")
    node.write_bytes(b"")
    real_lstat, real_open = os.lstat, os.open
    opened = []

    def lstat(path, *args, **kwargs):
        if Path(path) == node:
            return os.stat_result(
                (stat.S_IFCHR, 1, 1, 1, 0, 0, 0, 0, 0, 0), {"st_rdev": os.makedev(0, 0)}
            )
        return real_lstat(path, *args, **kwargs)

    def spy_open(path, *args, **kwargs):
        opened.append(Path(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(sandboxd_config.os, "lstat", lstat)
    monkeypatch.setattr(sandboxd_config.os, "open", spy_open)
    assert sandboxd_config.device_state(node) == "hidden"
    assert node not in opened


def test_any_other_character_node_is_opened(tmp_path, monkeypatch):
    """A character node with a real device number is judged by its open: here it opens, so it
    is visible."""
    node = _node(tmp_path, "/dev/tpm0")
    node.write_bytes(b"")
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        if Path(path) == node:
            return os.stat_result(
                (stat.S_IFCHR, 1, 1, 1, 0, 0, 0, 0, 0, 0),
                {"st_rdev": os.makedev(10, 224)},
            )
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(sandboxd_config.os, "lstat", lstat)
    with pytest.raises(LaunchError, match="can open"):
        sandboxd_config.device_state(node)


@pytest.mark.parametrize("name", ["chr", "sock"])
def test_systemds_own_inaccessible_nodes_are_hidden(name):
    """The nodes ``InaccessiblePaths=`` mounts over a device: chr (0:0) and its AF_UNIX
    fallback (open fails ENXIO), for root and non-root alike."""
    node = SYSTEMD_INACCESSIBLE / name
    if not os.path.lexists(node):
        pytest.skip(f"not run: this host has no {node}")
    assert sandboxd_config.device_state(node) == "hidden"


def test_a_node_whose_open_fails_eacces_is_hidden(tmp_path):
    if os.geteuid() == 0:
        pytest.skip(
            "not run: root opens a mode-000 file (the errno cases cover EACCES)"
        )
    node = _node(tmp_path, "/dev/sev-guest")
    node.write_bytes(b"report")
    node.chmod(0)
    try:
        assert sandboxd_config.device_state(node) == "hidden"
    finally:
        node.chmod(0o600)


def test_a_socket_node_is_hidden_by_enxio(tmp_path, monkeypatch):
    node = tmp_path / "d" / "tpmrm0"
    _socket_node(node, monkeypatch)
    with pytest.raises(OSError) as caught:
        os.open(node, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    assert caught.value.errno == errno.ENXIO
    assert sandboxd_config.device_state(node) == "hidden"


@pytest.mark.parametrize(
    "code",
    [errno.EACCES, errno.EPERM, errno.ENXIO, errno.ENODEV],
    ids=errno.errorcode.get,
)
def test_each_hiding_open_error_is_hidden(tmp_path, monkeypatch, code):
    node = _node(tmp_path, "/dev/tdx_guest")
    node.write_bytes(b"")
    real_open = os.open

    def failing_open(path, *args, **kwargs):
        if Path(path) == node:
            raise OSError(code, os.strerror(code), str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(sandboxd_config.os, "open", failing_open)
    assert sandboxd_config.device_state(node) == "hidden"


@pytest.mark.parametrize(
    "code", [errno.EBUSY, errno.EIO, errno.ENOENT], ids=errno.errorcode.get
)
def test_any_other_open_error_is_visible(tmp_path, monkeypatch, code):
    """EBUSY is a TPM node another opener holds: it exists and is reachable."""
    node = _node(tmp_path, "/dev/tpm0")
    node.write_bytes(b"")
    real_open = os.open

    def failing_open(path, *args, **kwargs):
        if Path(path) == node:
            raise OSError(code, os.strerror(code), str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(sandboxd_config.os, "open", failing_open)
    with pytest.raises(LaunchError, match="can reach"):
        sandboxd_config.device_state(node)


def test_a_node_that_opens_is_visible_and_closed_at_once(tmp_path):
    node = _node(tmp_path, "/dev/tpm0")
    node.write_bytes(b"quote")
    before = _open_fds()
    with pytest.raises(LaunchError, match=r"can open .*/dev/tpm0"):
        sandboxd_config.device_state(node)
    assert _open_fds() == before


def test_a_symlink_loop_or_an_unreachable_parent_is_visible(tmp_path):
    """Anything but absent or hidden refuses: an open that fails ELOOP, or an lstat that fails
    other than FileNotFoundError."""
    loop = _node(tmp_path, "/dev/tpm0")
    loop.symlink_to(loop.name)
    with pytest.raises(LaunchError, match="can reach"):
        sandboxd_config.device_state(loop)
    (tmp_path / "file").write_bytes(b"")
    with pytest.raises(LaunchError, match="cannot tell"):
        sandboxd_config.device_state(tmp_path / "file" / "tpm0")


def test_the_tdx_directory_absent_or_masked_is_not_visible(tmp_path):
    assert sandboxd_config.tdx_measurements_state(tmp_path / "none") == "absent"
    empty = tmp_path / "empty"
    empty.mkdir()  # root's view of InaccessiblePaths' mode-000 directory
    assert sandboxd_config.tdx_measurements_state(empty) == "hidden"
    masked = tmp_path / "masked"
    (masked / "measurements").mkdir(parents=True)
    masked.chmod(0)  # a non-root view: listing and lookup refused
    try:
        if os.geteuid() != 0:
            assert sandboxd_config.tdx_measurements_state(masked) == "hidden"
    finally:
        masked.chmod(0o700)
    # sysfs's form: /sys/class/misc/tdx_guest is a symlink to the device directory
    devices = tmp_path / "devices" / "virtual" / "misc" / "tdx_guest"
    devices.mkdir(parents=True)
    link = _node(tmp_path, TDX_DIR)
    link.symlink_to(devices)
    assert sandboxd_config.tdx_measurements_state(link) == "hidden"


@pytest.mark.parametrize(
    "entries", [["measurements"], ["dev"], ["measurements/rtmr3:sha384"]]
)
def test_the_tdx_directory_listing_anything_is_visible(tmp_path, entries):
    directory = tmp_path / "tdx_guest"
    directory.mkdir()
    for entry in entries:
        (directory / entry).parent.mkdir(parents=True, exist_ok=True)
        (directory / entry).write_bytes(b"")
    with pytest.raises(LaunchError, match="TDX measurement registers"):
        sandboxd_config.tdx_measurements_state(directory)


def test_the_tdx_directory_as_a_file_or_unreachable_is_visible(tmp_path):
    path = tmp_path / "tdx_guest"
    path.write_bytes(b"")
    with pytest.raises(LaunchError, match="TDX measurement registers"):
        sandboxd_config.tdx_measurements_state(path)
    with pytest.raises(LaunchError, match="cannot tell"):
        sandboxd_config.tdx_measurements_state(path / "measurements")


def test_an_snp_layout_under_the_unit_gives_the_specs_open_record(
    tmp_path, monkeypatch
):
    """Spec section 1.4's example: SEV-SNP, the device nodes masked (here the AF_UNIX form)."""
    root = tmp_path / "r"
    for path in ("/dev/sev-guest", "/dev/tpm0", "/dev/tpmrm0"):
        _socket_node(_node(root, path), monkeypatch)
    assert _check(tmp_path, root) == {
        "boot_key": "hidden",
        "configfs": "hidden",
        "devices": {
            "/dev/sev-guest": "hidden",
            "/dev/tdx_guest": "absent",
            "/dev/tpm0": "hidden",
            "/dev/tpmrm0": "hidden",
        },
        "tdx_measurements": "absent",
    }


def test_a_tdx_layout_under_the_unit_gives_hidden_measurements(tmp_path, monkeypatch):
    root = tmp_path / "r"
    for path in ("/dev/tdx_guest", "/dev/tpm0", "/dev/tpmrm0"):
        _socket_node(_node(root, path), monkeypatch)
    _node(root, TDX_DIR).mkdir()
    isolation = _check(tmp_path, root)
    assert isolation["devices"] == {
        "/dev/sev-guest": "absent",
        "/dev/tdx_guest": "hidden",
        "/dev/tpm0": "hidden",
        "/dev/tpmrm0": "hidden",
    }
    assert isolation["tdx_measurements"] == "hidden"


@pytest.mark.parametrize("visible", DEVICES)
def test_the_self_check_refuses_any_one_visible_device(tmp_path, monkeypatch, visible):
    root = tmp_path / "r"
    for path in DEVICES:
        if path == visible:
            _node(root, path).write_bytes(b"evidence")
        else:
            _socket_node(_node(root, path), monkeypatch)
    with pytest.raises(LaunchError, match=f"can open .*{visible}"):
        _check(tmp_path, root)


def test_the_self_check_refuses_visible_tdx_measurements(tmp_path):
    root = tmp_path / "r"
    (_node(root, TDX_DIR) / "measurements").mkdir(parents=True)
    with pytest.raises(LaunchError, match="TDX measurement registers"):
        _check(tmp_path, root)


def test_sandboxd_exits_78_before_its_launch_when_a_device_is_visible(
    tmp_path, monkeypatch
):
    """``python -m chutes_sandboxd`` runs the self-check first: a visible device ends the start
    with exit 78 before any credential is read."""
    root = tmp_path / "r"
    _node(root, "/dev/sev-guest").write_bytes(b"report")
    loaded = []
    monkeypatch.setattr(
        sandboxd_main,
        "self_check",
        functools.partial(
            sandboxd_config.self_check,
            tmp_path / "server.key",
            tmp_path / "tsm",
            root=root,
        ),
    )
    monkeypatch.setattr(
        sandboxd_main, "load_launch", lambda *args, **kwargs: loaded.append(args)
    )
    assert sandboxd_main.main(["6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"]) == 78
    assert loaded == []


# A TPM's sysfs interface. /sys/class/tpm/tpm0 is a symlink to the TPM's device
# directory, whose pcr-<bank>/<index> files read its PCRs; an SEV-SNP workload read
# pcr-sha256/7 there. The self-check judges each TPM node together with its sysfs entry.

TPM_SYSFS = {
    "/dev/tpm0": "/sys/class/tpm/tpm0",
    "/dev/tpmrm0": "/sys/class/tpmrm/tpmrm0",
}


def _tpm_sysfs(root: Path, node: str, *, masked: bool) -> Path:
    """sysfs's form under ``root``: the class entry links to the device directory, which holds
    the TPM's attributes (``masked``: the empty directory root sees through a mask instead).
    """
    name = Path(TPM_SYSFS[node]).name
    device = root / "sys/devices/platform/MSFT0101:00/tpm" / name
    device.mkdir(parents=True)
    if not masked:
        (device / "dev").write_text("253:0\n")
        if name == "tpm0":
            (device / "pcr-sha256").mkdir()
            (device / "pcr-sha256" / "7").write_text("A11C5239\n")
    link = _node(root, TPM_SYSFS[node])
    link.symlink_to(device)
    return link


def test_the_tpm_sysfs_paths_are_the_tpm_nodes():
    assert sandboxd_config.TPM_SYSFS_PATHS == TPM_SYSFS
    assert set(TPM_SYSFS) <= set(DEVICES)


def test_an_snp_layout_with_the_tpm_sysfs_visible_is_refused(tmp_path, monkeypatch):
    """The TPM leak as measured: the device nodes masked, the vTPM's sysfs directory
    readable. The start is refused before any open record."""
    root = tmp_path / "r"
    for path in ("/dev/sev-guest", "/dev/tpm0", "/dev/tpmrm0"):
        _socket_node(_node(root, path), monkeypatch)
    _tpm_sysfs(root, "/dev/tpm0", masked=False)
    with pytest.raises(
        LaunchError, match=r"TPM's sysfs interface .*/sys/class/tpm/tpm0"
    ):
        _check(tmp_path, root)


@pytest.mark.parametrize("node", sorted(TPM_SYSFS))
def test_either_tpm_sysfs_entry_visible_is_refused(tmp_path, monkeypatch, node):
    root = tmp_path / "r"
    for path in DEVICES:
        _socket_node(_node(root, path), monkeypatch)
    for other in TPM_SYSFS:
        _tpm_sysfs(root, other, masked=other != node)
    with pytest.raises(LaunchError, match=TPM_SYSFS[node]):
        _check(tmp_path, root)


def test_an_snp_layout_with_the_tpm_sysfs_masked_gives_the_specs_open_record(
    tmp_path, monkeypatch
):
    """The fixed unit: the nodes and each TPM's sysfs directory masked. The record's shape and
    values are spec section 1.4's."""
    root = tmp_path / "r"
    for path in ("/dev/sev-guest", "/dev/tpm0", "/dev/tpmrm0"):
        _socket_node(_node(root, path), monkeypatch)
    for node in TPM_SYSFS:
        _tpm_sysfs(root, node, masked=True)
    assert _check(tmp_path, root) == {
        "boot_key": "hidden",
        "configfs": "hidden",
        "devices": {
            "/dev/sev-guest": "hidden",
            "/dev/tdx_guest": "absent",
            "/dev/tpm0": "hidden",
            "/dev/tpmrm0": "hidden",
        },
        "tdx_measurements": "absent",
    }


@pytest.mark.parametrize(
    ("node_present", "sysfs_present", "expected"),
    [
        (False, False, "absent"),
        (True, False, "hidden"),
        (False, True, "hidden"),
        (True, True, "hidden"),
    ],
)
def test_a_tpm_entry_is_absent_only_when_node_and_sysfs_are(
    tmp_path, monkeypatch, node_present, sysfs_present, expected
):
    root = tmp_path / "r"
    if node_present:
        _socket_node(_node(root, "/dev/tpm0"), monkeypatch)
    if sysfs_present:
        _tpm_sysfs(root, "/dev/tpm0", masked=True)
    state = sandboxd_config.tpm_device_state(
        _node(root, "/dev/tpm0"), root / "sys/class/tpm/tpm0"
    )
    assert state == expected
    assert _check(tmp_path, root)["devices"]["/dev/tpm0"] == expected


def test_a_visible_tpm_node_is_refused_even_with_its_sysfs_masked(tmp_path):
    root = tmp_path / "r"
    _node(root, "/dev/tpm0").write_bytes(b"quote")
    _tpm_sysfs(root, "/dev/tpm0", masked=True)
    with pytest.raises(LaunchError, match=r"can open .*/dev/tpm0"):
        _check(tmp_path, root)


def test_an_unreachable_tpm_sysfs_entry_is_refused(tmp_path):
    (tmp_path / "file").write_bytes(b"")
    with pytest.raises(LaunchError, match="cannot tell"):
        sandboxd_config.tpm_device_state(
            tmp_path / "absent-node", tmp_path / "file" / "tpm0"
        )


def test_sandboxd_exits_78_when_the_tpm_sysfs_is_visible(tmp_path, monkeypatch):
    root = tmp_path / "r"
    _tpm_sysfs(root, "/dev/tpm0", masked=False)
    loaded = []
    monkeypatch.setattr(
        sandboxd_main,
        "self_check",
        functools.partial(
            sandboxd_config.self_check,
            tmp_path / "server.key",
            tmp_path / "tsm",
            root=root,
        ),
    )
    monkeypatch.setattr(
        sandboxd_main, "load_launch", lambda *args, **kwargs: loaded.append(args)
    )
    assert sandboxd_main.main(["6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"]) == 78
    assert loaded == []


# The units mask, and the open record names, tpm0 and tpmrm0 only. Any other TPM, as a node or as a
# sysfs class entry, refuses the start.


def _masked_snp_layout(root: Path, monkeypatch) -> None:
    """The fixed unit's SEV-SNP view: the nodes and each TPM's sysfs directory masked."""
    for path in ("/dev/sev-guest", "/dev/tpm0", "/dev/tpmrm0"):
        _socket_node(_node(root, path), monkeypatch)
    for node in TPM_SYSFS:
        _tpm_sysfs(root, node, masked=True)


def test_the_masked_layout_shows_no_other_tpm(tmp_path, monkeypatch):
    root = tmp_path / "r"
    _masked_snp_layout(root, monkeypatch)
    _node(root, "/dev/null").write_bytes(b"")  # not a TPM node: ignored
    _node(root, "/dev/tpm-ish").write_bytes(b"")
    assert sandboxd_config.other_tpms(root) == []
    assert sandboxd_config.other_tpms(tmp_path / "none") == []
    assert _check(tmp_path, root)["devices"]["/dev/tpm0"] == "hidden"


@pytest.mark.parametrize(
    "extra",
    [
        "/dev/tpm1",
        "/dev/tpmrm1",
        "/dev/tpm10",
        "/sys/class/tpm/tpm1",
        "/sys/class/tpmrm/tpmrm1",
        "/sys/class/tpm/other",
    ],
)
def test_a_tpm_other_than_tpm0_and_tpmrm0_is_refused(tmp_path, monkeypatch, extra):
    """A second TPM: the units leave it open and the record cannot name it, so even an empty
    (hidden-looking) entry refuses the start."""
    root = tmp_path / "r"
    _masked_snp_layout(root, monkeypatch)
    if extra.startswith("/dev/"):
        _node(root, extra).write_bytes(b"")
    else:
        _node(root, extra).mkdir()
    assert sandboxd_config.other_tpms(root) == [extra]
    with pytest.raises(LaunchError, match=f"TPM the units do not hide \\({extra}\\)"):
        _check(tmp_path, root)


def test_a_second_tpms_readable_pcrs_are_refused(tmp_path, monkeypatch):
    """The TPM leak through a second vTPM: tpm1's PCRs readable while tpm0 is masked."""
    root = tmp_path / "r"
    _masked_snp_layout(root, monkeypatch)
    device = root / "sys/devices/platform/MSFT0101:01/tpm/tpm1"
    (device / "pcr-sha256").mkdir(parents=True)
    (device / "pcr-sha256" / "7").write_text("A11C5239\n")
    _node(root, "/sys/class/tpm/tpm1").symlink_to(device)
    _node(root, "/dev/tpm1").write_bytes(b"quote")
    with pytest.raises(
        LaunchError, match=r"\(/dev/tpm1, /sys/class/tpm/tpm1\): the open record"
    ):
        _check(tmp_path, root)


def test_a_tpm_listing_that_fails_otherwise_is_refused(tmp_path):
    """A TPM directory that is a file cannot be listed: sandboxd cannot tell, so it refuses."""
    root = tmp_path / "r"
    _node(root, "/sys/class/tpmrm").write_bytes(b"")
    with pytest.raises(LaunchError, match="cannot tell which TPMs /sys/class/tpmrm"):
        sandboxd_config.other_tpms(root)


def test_sandboxd_exits_78_when_a_second_tpm_exists(tmp_path, monkeypatch):
    root = tmp_path / "r"
    _masked_snp_layout(root, monkeypatch)
    _node(root, "/dev/tpmrm1").write_bytes(b"")
    loaded = []
    monkeypatch.setattr(
        sandboxd_main,
        "self_check",
        functools.partial(
            sandboxd_config.self_check,
            tmp_path / "server.key",
            tmp_path / "tsm",
            root=root,
        ),
    )
    monkeypatch.setattr(
        sandboxd_main, "load_launch", lambda *args, **kwargs: loaded.append(args)
    )
    assert sandboxd_main.main(["6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"]) == 78
    assert loaded == []


def test_the_api_contract_ties_the_tpm_entries_to_the_image():
    """The record's TPM entries read the same from an image before the TPM mask, so the
    contract says a verifier takes their meaning from the pinned release, and names the
    second-TPM refusal."""
    api = Path(sandboxd_config.__file__).resolve().parents[1] / "API.md"
    text = " ".join(api.read_text("utf-8").split())
    assert "That meaning belongs to the image, not the record" in text
    assert "under the pinned release identity (the measurement)" in text
    assert "Any other TPM" in text and "fails the self-check" in text


# An SEV-SNP workload could list /sys/class/misc/sev-guest/ (its dev and power) while TDX's
# tdx_guest sysfs directory was masked. The units mask it the same way, and the self-check judges it
# together with /dev/sev-guest, as a TPM's node and sysfs entry: the open record's shape is
# unchanged.

SEV_GUEST_SYSFS = "/sys/class/misc/sev-guest"


def _sev_guest_sysfs(root: Path, *, masked: bool) -> Path:
    """sysfs's form under ``root``: the misc class entry links to the device directory, which
    lists ``dev`` and ``power`` (``masked``: the empty directory root sees through a mask).
    """
    device = root / "sys/devices/virtual/misc/sev-guest"
    device.mkdir(parents=True)
    if not masked:
        (device / "dev").write_text("10:123\n")
        (device / "power").mkdir()
    link = _node(root, SEV_GUEST_SYSFS)
    link.symlink_to(device)
    return link


def test_the_sev_guest_node_is_judged_with_its_misc_class_sysfs_entry():
    assert sandboxd_config.SEV_GUEST_SYSFS_PATH == SEV_GUEST_SYSFS
    assert sandboxd_config.DEVICE_SYSFS_PATHS["/dev/sev-guest"][:2] == (
        SEV_GUEST_SYSFS,
        "dev",
    )
    assert {
        node: directory
        for node, (
            directory,
            _entry,
            _what,
        ) in sandboxd_config.DEVICE_SYSFS_PATHS.items()
    } == {**TPM_SYSFS, "/dev/sev-guest": SEV_GUEST_SYSFS}
    # TDX's misc directory stays its own record key, never a devices entry
    assert "/dev/tdx_guest" not in sandboxd_config.DEVICE_SYSFS_PATHS


def test_an_snp_layout_with_the_sev_guest_sysfs_listable_is_refused(
    tmp_path, monkeypatch
):
    """V9 as found: the device nodes and each TPM's sysfs masked, the sev-guest misc directory
    listable. The start is refused before any open record."""
    root = tmp_path / "r"
    _masked_snp_layout(root, monkeypatch)
    _sev_guest_sysfs(root, masked=False)
    with pytest.raises(
        LaunchError,
        match=r"SEV-SNP guest device's sysfs interface \(.*/sys/class/misc/sev-guest\)",
    ):
        _check(tmp_path, root)


def test_a_sev_guest_sysfs_entry_that_lists_anything_is_refused(tmp_path, monkeypatch):
    """Not only its ``dev``: a directory that lists any entry is visible."""
    root = tmp_path / "r"
    _masked_snp_layout(root, monkeypatch)
    link = _sev_guest_sysfs(root, masked=True)
    (link / "power").mkdir()
    with pytest.raises(LaunchError, match="SEV-SNP guest device's sysfs interface"):
        _check(tmp_path, root)


def test_an_snp_layout_with_the_sev_guest_sysfs_masked_records_it_hidden(
    tmp_path, monkeypatch
):
    """The fixed units: every node, each TPM's sysfs and the sev-guest misc directory masked. The
    open record (and memberd's member_open, the same self-check) keeps its shape and values.
    """
    root = tmp_path / "r"
    _masked_snp_layout(root, monkeypatch)
    _sev_guest_sysfs(root, masked=True)
    assert _check(tmp_path, root) == {
        "boot_key": "hidden",
        "configfs": "hidden",
        "devices": {
            "/dev/sev-guest": "hidden",
            "/dev/tdx_guest": "absent",
            "/dev/tpm0": "hidden",
            "/dev/tpmrm0": "hidden",
        },
        "tdx_measurements": "absent",
    }


@pytest.mark.parametrize(
    ("node_present", "sysfs_present", "expected"),
    [
        (False, False, "absent"),
        (True, False, "hidden"),
        (False, True, "hidden"),
        (True, True, "hidden"),
    ],
)
def test_the_sev_guest_entry_is_absent_only_when_node_and_sysfs_are(
    tmp_path, monkeypatch, node_present, sysfs_present, expected
):
    """A TDX member has neither (absent); a masked SEV-SNP member shows each one hidden."""
    root = tmp_path / "r"
    if node_present:
        _socket_node(_node(root, "/dev/sev-guest"), monkeypatch)
    if sysfs_present:
        _sev_guest_sysfs(root, masked=True)
    state = sandboxd_config.sev_guest_device_state(
        _node(root, "/dev/sev-guest"), root / SEV_GUEST_SYSFS.lstrip("/")
    )
    assert state == expected
    assert _check(tmp_path, root)["devices"]["/dev/sev-guest"] == expected


def test_a_visible_sev_guest_node_is_refused_even_with_its_sysfs_masked(tmp_path):
    root = tmp_path / "r"
    _node(root, "/dev/sev-guest").write_bytes(b"report")
    _sev_guest_sysfs(root, masked=True)
    with pytest.raises(LaunchError, match=r"can open .*/dev/sev-guest"):
        _check(tmp_path, root)


def test_sandboxd_exits_78_when_the_sev_guest_sysfs_is_listable(tmp_path, monkeypatch):
    root = tmp_path / "r"
    _masked_snp_layout(root, monkeypatch)
    _sev_guest_sysfs(root, masked=False)
    loaded = []
    monkeypatch.setattr(
        sandboxd_main,
        "self_check",
        functools.partial(
            sandboxd_config.self_check,
            tmp_path / "server.key",
            tmp_path / "tsm",
            root=root,
        ),
    )
    monkeypatch.setattr(
        sandboxd_main, "load_launch", lambda *args, **kwargs: loaded.append(args)
    )
    assert sandboxd_main.main(["6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"]) == 78
    assert loaded == []


def test_the_api_contract_ties_the_sev_guest_entry_to_its_sysfs_directory():
    api = Path(sandboxd_config.__file__).resolve().parents[1] / "API.md"
    text = " ".join(api.read_text("utf-8").split())
    assert (
        "The `/dev/sev-guest` entry covers the node and the SEV-SNP guest device's"
        in text
    )
    assert (
        "(`/sys/class/misc/sev-guest`, the twin of TDX's `tdx_guest` directory)" in text
    )
