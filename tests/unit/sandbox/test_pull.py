"""The credential-free digest pull from the measured mirror."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from chutes_sandbox import pull, storage
from chutes_sandbox.errors import (
    BodyInvalid,
    DigestMismatch,
    ImagePullFailed,
    StorageFailed,
)
from chutes_sandbox.payload import RUNTIME_SCRATCH, RUNTIME_TMPFS
from chutes_sandboxd.podman import Podman, argv_contains_forbidden

from .fakes import MIRROR, FakeTD, payload

MEASURED = {"endpoint": MIRROR, "repository_prefix": "sandbox/"}
SANDBOX_ID = payload()["sandbox_id"]


async def _podman(td: FakeTD, runtime=RUNTIME_TMPFS) -> Podman:
    """The sandbox's podman over its prepared store (the pull stages on the store)."""
    (td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_ID / "pull").mkdir(
        parents=True
    )
    (td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_ID / "helpers").mkdir(
        parents=True
    )
    await storage.prepare_storage(td.host, SANDBOX_ID, runtime)
    return td.host.podman(SANDBOX_ID, runtime["storage"]["mode"])


async def _pull(td: FakeTD, image, runtime=RUNTIME_TMPFS) -> dict:
    return await pull.pull_image(
        await _podman(td, runtime), image, MEASURED, mountinfo=td.paths.mountinfo
    )


@pytest.mark.asyncio
async def test_the_exact_pull_argv_runs_in_the_pull_cgroup(tmp_path):
    td = FakeTD(tmp_path)
    image = payload()["image"]
    result = await _pull(td, image)
    pull_argv = td.podman_calls[0]
    base = td.paths.run_root / SANDBOX_ID / "storage"
    assert pull_argv == [
        "/usr/bin/podman",
        f"--root={base}/root",
        f"--runroot={base}/runroot",
        f"--tmpdir={base}/tmp",
        "--storage-driver=overlay",
        "--cgroup-manager=cgroupfs",
        "pull",
        f"{MIRROR}/{image['repository']}@{image['manifest_digest']}",
    ]
    assert not argv_contains_forbidden(pull_argv)
    for forbidden in ("--tls-verify", "--cert-dir", "--creds", "--authfile"):
        assert not any(argument.startswith(forbidden) for argument in pull_argv)
    assert td.podman_children[0] == "pull"
    assert td.podman_children[1] == "helpers"
    assert result["manifest_digest"] == image["manifest_digest"]
    assert result["platform"] == "linux/amd64"
    assert result["image_config"]["config"]["User"] == "app"


@pytest.mark.parametrize(
    "change",
    [
        {"mirror": "sandbox-api.example:5000"},
        {"mirror": MIRROR.rsplit(":", 1)[0] + ":5001"},
        {"repository": "library/python"},
        {"repository": "sandbox/../library/python"},
        {"repository": "sandbox/UPPER"},
        {"manifest_digest": "latest"},
        {"platform": "linux/arm64"},
    ],
)
@pytest.mark.asyncio
async def test_a_foreign_source_is_refused_before_any_network_action(tmp_path, change):
    td = FakeTD(tmp_path)
    image = {**payload()["image"], **change}
    with pytest.raises(BodyInvalid):
        await _pull(td, image)
    assert td.podman_calls == []


@pytest.mark.asyncio
async def test_a_digest_mismatch(tmp_path):
    td = FakeTD(tmp_path)
    td.pull_digest = "sha256:" + "1" * 64
    with pytest.raises(DigestMismatch):
        await _pull(td, payload()["image"])


@pytest.mark.asyncio
async def test_a_refusal_after_a_successful_pull_is_marked_pulled(
    tmp_path, monkeypatch
):
    """The member image store removes an image podman pulled but a check refused; the refusal says
    so (``pulled``), a failed pull does not, and the read-back carries the id.
    """
    td = FakeTD(tmp_path / "digest")
    td.pull_digest = "sha256:" + "1" * 64
    with pytest.raises(DigestMismatch) as raised:
        await _pull(td, payload()["image"])
    assert raised.value.pulled is True
    td = FakeTD(tmp_path / "inspect")
    td.fail("podman image inspect", 125, "Error: reading image config")
    with pytest.raises(ImagePullFailed) as raised:
        await _pull(td, payload()["image"])
    assert raised.value.pulled is True
    td = FakeTD(tmp_path / "staging")
    monkeypatch.setattr(pull, "remove_staging", lambda paths: False)
    with pytest.raises(StorageFailed) as raised:
        await _pull(td, payload()["image"])
    assert raised.value.pulled is True
    monkeypatch.undo()
    td = FakeTD(tmp_path / "failed")
    td.fail("podman pull", 125, "manifest unknown")
    with pytest.raises(ImagePullFailed) as raised:
        await _pull(td, payload()["image"])
    assert getattr(raised.value, "pulled", False) is False
    readback = await _pull(FakeTD(tmp_path / "ok"), payload()["image"])
    assert readback["image_id"] is None  # FakeTD's inspect gives no Id


@pytest.mark.asyncio
async def test_a_pull_failure_and_enospc_on_the_tmpfs(tmp_path):
    for stderr in ("manifest unknown", "writing blob: no space left on device"):
        td = FakeTD(tmp_path / stderr.split()[0])
        td.fail("podman pull", 125, stderr)
        with pytest.raises(ImagePullFailed):
            await _pull(td, payload()["image"])


@pytest.mark.asyncio
async def test_podman_runs_with_a_fixed_environment_and_no_credentials(tmp_path):
    td = FakeTD(tmp_path)
    seen = {}

    async def spawner(*argv, env=None, preexec_fn=None, **kwargs):
        seen["env"] = env
        seen.setdefault("envs", []).append(env)
        preexec_fn()
        from .fakes import FakeProcess

        if "inspect" in argv:
            return FakeProcess(
                stdout=json.dumps(
                    [
                        {
                            "Digest": payload()["image"]["manifest_digest"],
                            "Os": "linux",
                            "Architecture": "amd64",
                            "Config": {},
                        }
                    ]
                ).encode()
            )
        return FakeProcess()

    td.host.podman_spawner = spawner
    await _pull(td, payload()["image"])
    assert set(seen["env"]) == {"PATH", "LANG", "CONTAINERS_CONF_OVERRIDE", "TMPDIR"}
    assert (
        seen["env"]["CONTAINERS_CONF_OVERRIDE"] == "/etc/chutes-sandbox/containers.conf"
    )
    # The fixed set and a TMPDIR in the sandbox's own store: the pull's is its staging
    # directory, every other podman call's the store's temp.
    pull_env, inspect_env = seen["envs"]
    store = td.paths.run_root / SANDBOX_ID / "storage"
    assert pull_env == {**inspect_env, "TMPDIR": str(store / "staging")}
    assert inspect_env["TMPDIR"] == str(store / "root" / "tmp")
    procs = (
        td.paths.cgroup_root
        / "chutes-sandboxes"
        / SANDBOX_ID
        / "helpers"
        / "cgroup.procs"
    )
    assert procs.read_text() == str(os.getpid())


def test_mirror_ca_sha256_reads_the_installed_certs_d_entry(tmp_path):
    td = FakeTD(tmp_path)
    import hashlib

    assert (
        pull.mirror_ca_sha256(td.paths.certs_d, MIRROR)
        == hashlib.sha256(b"fixture validator CA\n").hexdigest()
    )


def test_the_wrapper_refuses_forbidden_arguments():
    podman = Podman(SANDBOX_ID, "scratch")
    for bad in ("--tls-verify=false", "--creds=a:b", "--authfile=/x", "--privileged"):
        with pytest.raises(ValueError):
            podman.argv("pull", bad, "x")


# each pull stages on its sandbox's store ----------------------------------


@pytest.mark.parametrize(
    "runtime", [RUNTIME_TMPFS, RUNTIME_SCRATCH], ids=["tmpfs", "scratch"]
)
@pytest.mark.parametrize("outcome", ["pulled", "failed"])
@pytest.mark.asyncio
async def test_each_pull_carries_its_sandboxs_staging_tmpdir(
    tmp_path, runtime, outcome
):
    td = FakeTD(tmp_path)
    if outcome == "failed":
        td.fail("podman pull", 125, "writing blob: no space left on device")
    staging = (
        td.paths.run_root / SANDBOX_ID / "storage" / "staging"
        if runtime is RUNTIME_TMPFS
        else td.paths.scratch_root / f"{SANDBOX_ID}.staging"
    )
    temp = (
        td.paths.run_root / SANDBOX_ID / "storage" / "root" / "tmp"
        if runtime is RUNTIME_TMPFS
        else td.paths.scratch_root / SANDBOX_ID / "tmp"
    )
    seen = []
    spawn = td.host.podman_spawner

    async def spy(*argv, env=None, **kwargs):
        if "pull" in argv:
            tmpdir = Path(env["TMPDIR"])
            seen.append((tmpdir, tmpdir.is_dir(), tmpdir.stat().st_mode & 0o777))
        else:  # never the staging directory, and never podman's own default
            assert env["TMPDIR"] == str(temp)
        return await spawn(*argv, env=env, **kwargs)

    td.host.podman_spawner = spy
    if outcome == "failed":
        with pytest.raises(ImagePullFailed):
            await _pull(td, payload()["image"], runtime)
    else:
        await _pull(td, payload()["image"], runtime)
    assert seen == [(staging, True, 0o700)]
    assert not staging.exists()  # removed after the pull, whatever its result


@pytest.mark.asyncio
async def test_a_refused_source_makes_no_staging_directory(tmp_path):
    td = FakeTD(tmp_path)
    with pytest.raises(BodyInvalid):
        await _pull(td, {**payload()["image"], "manifest_digest": "latest"})
    assert not (td.paths.run_root / SANDBOX_ID / "storage" / "staging").exists()
    assert td.podman_calls == []


@pytest.mark.asyncio
async def test_a_staging_directory_on_the_wrong_mount_runs_no_pull(tmp_path):
    from chutes_sandbox.errors import ReadbackMismatch

    td = FakeTD(tmp_path)
    podman = await _podman(td)
    td.mounts.append(f"60 50 0:41 / {podman.paths.staging} rw - tmpfs tmpfs rw,size=1k")
    td._write_mounts()
    with pytest.raises(ReadbackMismatch):
        await pull.pull_image(
            podman, payload()["image"], MEASURED, mountinfo=td.paths.mountinfo
        )
    assert td.podman_calls == [] and not podman.paths.staging.exists()
