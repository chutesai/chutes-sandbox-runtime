"""The fresh root grader from sandboxd's own store."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest
from chutes_sandbox import container as standard
from chutes_sandbox.openshell import handoff
from chutes_sandbox_common import sandbox_session as ss

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))
import sandbox_v5_vectors as v5  # noqa: E402

KEY = "4b1f0c5e-0000-4000-8000-0000000000aa"
RUNTIME = ss.RUNTIME_POLICIES_V2["tmpfs"]
MASKS = ["--security-opt=mask=/proc/bus/pci:/sys/bus/pci"]


class Result:
    def __init__(self, rc=0, stdout=b"", stderr=b""):
        self.rc, self.stdout, self.stderr = rc, stdout, stderr


def created_document(arguments) -> dict:
    """What podman 5.7's inspect reads back of a ``podman create`` (the parts the handoff reads):
    the entrypoint, the command after the image, the binds and volumes, no podman init.
    """
    flags = [a for a in arguments[1:] if a.startswith("--")]
    positional = [a for a in arguments[1:] if not a.startswith("--")]
    image, command = positional[0], positional[1:]
    (entrypoint,) = [a.split("=", 1)[1] for a in flags if a.startswith("--entrypoint=")]
    mounts = []
    for flag in flags:
        if not flag.startswith("--mount="):
            continue
        fields = dict(item.split("=", 1) for item in flag[8:].split(","))
        if fields["type"] == "bind":
            mounts.append(
                {
                    "Type": "bind",
                    "Source": fields["source"],
                    "Destination": fields["destination"],
                    "RW": fields.get("ro") != "true",
                }
            )
        else:
            mounts.append(
                {
                    "Type": "volume",
                    "Name": fields["source"],
                    "Destination": fields["destination"],
                    "RW": True,
                }
            )
    return {
        "Image": image,
        "Path": entrypoint,
        "Args": command,
        "Config": {"Entrypoint": [entrypoint], "Cmd": command},
        "Mounts": mounts,
        "HostConfig": {"Init": False},
    }


TASK_IMAGE = "3" * 64
# The workload's mounts as the driver makes them: the runtime binary, the two channel volumes
# and, for an image without a WorkingDir of its own, the workspace volume.
CHANNEL_MOUNTS = [
    {
        "Type": "bind",
        "Source": "/run/x/openshell-sandbox",
        "Destination": "/opt/openshell/bin/openshell-sandbox",
    },
    {
        "Type": "volume",
        "Name": "openshell-sandbox-x-channel",
        "Destination": "/.openshell/channel",
    },
    {
        "Type": "volume",
        "Name": "openshell-sandbox-x-control",
        "Destination": "/.openshell/channel/control",
    },
]
WORKSPACE_MOUNT = {
    "Type": "volume",
    "Name": "openshell-sandbox-x-workspace",
    "Destination": "/sandbox",
}


class FakePodman:
    def __init__(
        self,
        name,
        log,
        fail=None,
        ulimits=None,
        created=None,
        working_dir="",
        mounts=None,
    ):
        self.name, self.log, self.fail = name, log, fail
        # the grader's HostConfig.Ulimits as podman 5.7 reads --ulimit=core=0:-1 back
        self.ulimits = (
            [dict(standard.CORE_ULIMIT_READBACK)] if ulimits is None else ulimits
        )
        self.started = False
        # sandboxd's own store: the grader as its create made it (``created`` edits it)
        self.created_edit = created
        self.created = None
        # the task image's config WorkingDir (None: the config names none) and the
        # workload's mounts
        self.working_dir = working_dir
        self.mounts = [WORKSPACE_MOUNT] if mounts is None else mounts

    def _ulimits(self) -> list:
        # podman 5.7's start adds its own NOFILE and NPROC to the spec, so a started container's
        # inspect carries them beside the created core rlimit.
        if not self.started:
            return self.ulimits
        return self.ulimits + [
            {"Name": "RLIMIT_NOFILE", "Soft": 1048576, "Hard": 1048576},
            {"Name": "RLIMIT_NPROC", "Soft": 1048576, "Hard": 1048576},
        ]

    async def run(self, *arguments, timeout=None):
        self.log.append((self.name, arguments))
        if self.fail and arguments[0] == self.fail:
            return Result(125, b"", b"Error: refused")
        if arguments[0] == "start":
            self.started = True
        if arguments[0] == "create":
            self.created = created_document(arguments)
            if self.created_edit is not None:
                self.created_edit(self.created)
        if arguments[:2] == ("container", "inspect") and self.created is not None:
            document = json.loads(json.dumps(self.created))
            document["HostConfig"]["Ulimits"] = self._ulimits()
            return Result(stdout=json.dumps([document]).encode())
        if arguments[:2] == ("image", "inspect"):
            config = {"User": "app"}
            if self.working_dir is not None:
                config["WorkingDir"] = self.working_dir
            return Result(
                stdout=json.dumps([{"Id": arguments[2], "Config": config}]).encode()
            )
        if arguments[:2] == ("container", "inspect"):
            return Result(
                stdout=json.dumps(
                    [
                        {
                            "Image": TASK_IMAGE,
                            "Mounts": self.mounts,
                            "Config": {
                                "Labels": {
                                    "openshell.ai/sandbox-id": "x",
                                    "openshell.ai/isolation-role": "sandbox",
                                    "other": "1",
                                }
                            },
                            "HostConfig": {"Ulimits": self._ulimits()},
                        }
                    ]
                ).encode()
            )
        if arguments[0] == "diff":
            return Result(
                stdout=b"C /tmp\nA /tmp/agent-tmp.txt\nA /sandbox/result.txt\n"
            )
        if arguments[0] == "commit":
            return Result(stdout=("sha256:" + "c" * 64 + "\n").encode())
        if arguments[:2] == ("volume", "export"):
            target = next(item for item in arguments if item.startswith("--output="))[
                9:
            ]
            Path(target).write_bytes(b"workspace tar")
        if arguments[0] == "save":
            target = next(item for item in arguments if item.startswith("--output="))[
                9:
            ]
            Path(target).write_bytes(b"oci archive")
        return Result()


def _context(
    tmp_path,
    log,
    built,
    fail=None,
    ulimits=None,
    created=None,
    protect=None,
    store=None,
    own=None,
    **posture,
):
    stopped_units = []

    async def stop_pair():
        log.append(("gateway", ("sandbox", "stop")))

    async def stop_unit(name):
        stopped_units.append(name)
        log.append(("systemctl", ("stop", name)))

    async def no_protect():
        return None

    async def read_back():
        # The grader as created: in the egress netns of this sandbox's key.
        return v5.grader_readback(
            built["session"], **{"network_mode": f"ns:/run/netns/sbx-{KEY}", **posture}
        )

    return handoff.HandoffContext(
        key=KEY,
        sandbox_id=built["session"]["sandbox_id"],
        stop_pair=stop_pair,
        stop_unit=stop_unit,
        store=store or FakePodman("store", log, fail),
        own=own
        or FakePodman(
            "own",
            log,
            fail if fail in ("load", "create", "start") else None,
            ulimits=ulimits,
            created=created,
        ),
        workload_container=built["session"]["posture"]["workload"]["container"],
        scratch=tmp_path / "handoff",
        runtime=RUNTIME,
        masks=MASKS,
        read_back=read_back,
        protect_init=protect or no_protect,
    )


def test_the_grader_is_the_standard_posture_as_root_with_the_workspace():
    arguments = handoff.grader_create_arguments(
        KEY, "s-id", "localhost/chutes-openshell/grade:k", RUNTIME, MASKS,
        volume="chutes-grade-k", workspace="/sandbox", clear_labels=["openshell.ai/sandbox-id"],
    )  # fmt: skip
    assert f"--name={standard.container_name('s-id')}" in arguments
    assert "--user=0:0" in arguments
    assert "--cap-add=" + ",".join(standard.CAPABILITIES) in arguments
    assert f"--security-opt=seccomp={standard.SECCOMP_PROFILE}" in arguments
    assert "--security-opt=no-new-privileges" in arguments
    assert f"--uidmap={standard.UID_MAP}" in arguments
    assert f"--network=ns:/run/netns/sbx-{KEY}" in arguments
    assert f"--cgroup-parent=/chutes-sandboxes/{KEY}" in arguments
    assert "--mount=type=volume,source=chutes-grade-k,destination=/sandbox" in arguments
    assert "--label=openshell.ai/sandbox-id=" in arguments
    # The standard posture's one rlimit flag.
    assert arguments.count(f"--ulimit={standard.CORE_ULIMIT}") == 1
    # The container's oom_score_adj, 0, as the standard path's.
    assert arguments.count(standard.OOM_SCORE_ADJ_FLAG) == 1
    # Its PID 1 is the standard workload's init (the measured busybox's shell, the idle sleep its
    # child), never ``sleep`` itself.
    assert arguments.count(standard.RUNC_INIT_BIND) == 1
    assert arguments[-4:] == [
        f"--entrypoint={standard.RUNC_INIT_DESTINATION}",
        "localhost/chutes-openshell/grade:k",
        *standard.RUNC_INIT_COMMAND,
    ]
    assert "--entrypoint=sleep" not in arguments and "infinity" not in arguments
    assert not any(
        argument.startswith(("--privileged", "--volume", "--device"))
        for argument in arguments
    )


def test_a_completed_handoff_stops_everything_first_and_records_a_valid_outcome(
    tmp_path,
):
    built = v5.variant_session("agent")
    log: list = []
    outcome = asyncio.run(handoff.run_handoff(_context(tmp_path, log, built)))
    assert outcome["status"] == "completed", outcome
    assert outcome["stopped"] == ["gateway", "podman-service", "supervisor", "workload"]
    assert outcome["diff_entries"] == 3 and outcome["image_id"] == "sha256:" + "c" * 64
    ss._grade_handoff_ok(
        {"stage": "outcome", "data": outcome}, built["session"], "grade_handoff"
    )
    order = [
        entry[1][0] if entry[0] != "systemctl" else ("stop", entry[1][1])
        for entry in log
    ]
    # The pair, the gateway and the Podman service are stopped before anything is read.
    assert order[:4] == [
        "sandbox",
        ("stop", "gateway"),
        ("stop", "podman-service"),
        "container",
    ]
    commands = [
        (name, arguments[0]) for name, arguments in log if name in ("store", "own")
    ]
    assert ("store", "commit") in commands and ("own", "load") in commands
    # The grade volume's root is the grader's root (host 200000), so the grader can write in its
    # workspace (podman 5.7: a plain volume's root is host root, unmapped there).
    (volume,) = [
        arguments
        for name, arguments in log
        if name == "own" and arguments[:2] == ("volume", "create")
    ]
    assert volume == (
        "volume",
        "create",
        "--opt=o=uid=200000,gid=200000",
        handoff.GRADE_VOLUME.format(key=KEY),
    )
    assert handoff.grader_root_ids() == (200000, 200000)
    assert commands.index(("store", "save")) < commands.index(("own", "load"))
    create = next(
        arguments
        for name, arguments in log
        if name == "own" and arguments[0] == "create"
    )
    assert (
        "--label=openshell.ai/sandbox-id=" in create
        and "--label=openshell.ai/isolation-role=" in create
    )
    assert "--label=other=" not in create
    assert not (tmp_path / "handoff" / "grade-image.tar").exists()
    # The grader's HostConfig is read as created, before its start (podman's start adds NOFILE and
    # NPROC, which the core rlimit check refuses).
    own = [arguments[:2] for name, arguments in log if name == "own"]
    assert own.index(("container", "inspect")) < own.index(
        ("start", standard.container_name(built["session"]["sandbox_id"]))
    )


def test_a_failed_handoff_logs_its_cause(tmp_path, caplog):
    """The outcome carries the code only; the cause (here the stopped store's inspect) reaches
    sandboxd's journal."""
    built = v5.variant_session("agent")
    with caplog.at_level("WARNING", logger="chutes_sandbox.openshell.handoff"):
        outcome = asyncio.run(
            handoff.run_handoff(_context(tmp_path, [], built, fail="container"))
        )
    assert outcome["status"] == "failed"
    assert outcome["error_code"] == "grade_handoff_failed"
    assert "inspect failed (rc=125): Error: refused" in caplog.text


def test_a_failed_step_is_a_failed_outcome_naming_what_was_stopped(tmp_path):
    built = v5.variant_session("agent")
    outcome = asyncio.run(
        handoff.run_handoff(_context(tmp_path, [], built, fail="commit"))
    )
    assert (
        outcome["status"] == "failed"
        and outcome["error_code"] == "grade_handoff_failed"
    )
    assert outcome["stopped"] == ["gateway", "podman-service", "supervisor", "workload"]
    ss._grade_handoff_ok(
        {"stage": "outcome", "data": outcome}, built["session"], "grade_handoff"
    )


@pytest.mark.parametrize(
    "change, word",
    [
        ({"capabilities": ["CAP_CHOWN"]}, "capabilities"),
        (
            {
                "capabilities": sorted(
                    [f"CAP_{name}" for name in standard.CAPABILITIES]
                    + ["CAP_SYS_ADMIN"]
                )
            },
            "capabilities",
        ),
        ({"no_new_privileges": False}, "no_new_privileges"),
        ({"uid_map": "0:0:4294967295"}, "id maps"),
        ({"gid_map": "0:0:4294967295"}, "id maps"),
        ({"user": "1000:1000"}, "user"),
        ({"network_mode": "host"}, "network"),
        ({"network_mode": "none"}, "network"),
        ({"network_mode": "ns:/run/netns/sbx-another"}, "network"),
        ({"privileged": True}, "privileged"),
        ({"devices": ["/dev/sev-guest"]}, "devices"),
    ],
)
def test_a_grader_reading_back_off_its_posture_fails_the_handoff(
    tmp_path, change, word
):
    """The grader's read-back is held to the posture it was created with in the TD,
    before the handoff completes (and so before the advance to grading can)."""
    built = v5.variant_session("agent")
    problems = handoff.grader_problems(
        v5.grader_readback(
            built["session"], **{"network_mode": f"ns:/run/netns/sbx-{KEY}", **change}
        ),
        KEY,
    )
    assert any(word in problem for problem in problems), problems
    outcome = asyncio.run(handoff.run_handoff(_context(tmp_path, [], built, **change)))
    assert outcome["status"] == "failed"
    assert outcome["error_code"] == "grade_handoff_failed"
    assert outcome["grader_posture"] is None
    ss._grade_handoff_ok(
        {"stage": "outcome", "data": outcome}, built["session"], "grade_handoff"
    )


def test_the_graders_own_posture_reads_back_clean():
    built = v5.variant_session("agent")
    assert (
        handoff.grader_problems(
            v5.grader_readback(
                built["session"], network_mode=f"ns:/run/netns/sbx-{KEY}"
            ),
            KEY,
        )
        == []
    )


def test_a_handoff_failing_before_the_stops_names_none(tmp_path):
    built = v5.variant_session("agent")
    context = _context(tmp_path, [], built)

    async def broken():
        raise RuntimeError("the gateway is gone")

    context.stop_pair = broken
    outcome = asyncio.run(handoff.run_handoff(context))
    assert outcome["status"] == "failed" and outcome["stopped"] == []


@pytest.mark.parametrize(
    "ulimits",
    [
        [],
        [{"Name": "RLIMIT_CORE", "Soft": 1024, "Hard": -1}],
        [
            {"Name": "RLIMIT_CORE", "Soft": 0, "Hard": -1},
            {"Name": "RLIMIT_NOFILE", "Soft": 1024, "Hard": 1024},
        ],
    ],
)
def test_a_grader_whose_core_rlimit_reads_back_otherwise_fails_the_handoff(
    tmp_path, ulimits
):
    """The grader's core rlimit is read back (``HostConfig.Ulimits``), as the standard path's:
    exactly RLIMIT_CORE soft 0, hard unlimited."""
    built = v5.variant_session("agent")
    posture = v5.grader_readback(
        built["session"], network_mode=f"ns:/run/netns/sbx-{KEY}"
    )
    problems = handoff.grader_problems(posture, KEY, host_config={"Ulimits": ulimits})
    assert any("ulimits" in problem for problem in problems), problems
    assert (
        handoff.grader_problems(
            posture,
            KEY,
            host_config={"Ulimits": [dict(standard.CORE_ULIMIT_READBACK)]},
        )
        == []
    )
    outcome = asyncio.run(
        handoff.run_handoff(_context(tmp_path, [], built, ulimits=ulimits))
    )
    assert outcome["status"] == "failed"
    assert outcome["error_code"] == "grade_handoff_failed"
    assert outcome["grader_posture"] is None


# The grader's PID 1: the standard workload's init ---------------------------------------------


def _grader_arguments() -> list:
    return handoff.grader_create_arguments(
        KEY, "s-id", "localhost/chutes-openshell/grade:k", RUNTIME, MASKS,
        volume="chutes-grade-k", workspace="/sandbox", clear_labels=[],
    )  # fmt: skip


def test_the_graders_create_passes_the_standard_argument_check_with_its_init():
    """The create carries the one init bind ``container.check_arguments`` admits (and no
    podman ``--init``), so the grader reaps what the grading re-parents to its PID 1."""
    arguments = _grader_arguments()
    standard.check_arguments(arguments)
    assert not any(a.startswith("--init") for a in arguments)
    assert handoff.grader_init_problems(created_document(arguments)) == []


def _break_entrypoint(document):
    document["Config"]["Entrypoint"] = ["sleep"]


def _break_cmd(document):
    document["Config"]["Cmd"] = ["infinity"]


def _break_path(document):
    document["Path"] = "sleep"


def _break_args(document):
    document["Args"] = ["infinity"]


def _podman_init(document):
    document["HostConfig"]["Init"] = True


def _no_init_bind(document):
    document["Mounts"] = [
        m for m in document["Mounts"] if m["Destination"] != "/.chutes-init/sh"
    ]


def _init_bind_writable(document):
    for mount in document["Mounts"]:
        if mount["Destination"] == "/.chutes-init/sh":
            mount["RW"] = True


def _init_bind_other_source(document):
    for mount in document["Mounts"]:
        if mount["Destination"] == "/.chutes-init/sh":
            mount["Source"] = "/usr/bin/busybox"


def _second_init_mount(document):
    document["Mounts"].append(
        {"Type": "bind", "Source": "/etc/chutes-sandbox/hosts",
         "Destination": "/.chutes-init/x", "RW": False}
    )  # fmt: skip


@pytest.mark.parametrize(
    "edit, word",
    [
        (_break_entrypoint, "entrypoint"),
        (_break_cmd, "cmd"),
        (_break_path, "path"),
        (_break_args, "args"),
        (_podman_init, "init="),
        (_no_init_bind, "init mounts"),
        (_init_bind_writable, "init mounts"),
        (_init_bind_other_source, "init mounts"),
        (_second_init_mount, "init mounts"),
    ],
)
def test_a_grader_whose_init_reads_back_otherwise_fails_the_handoff(
    tmp_path, edit, word
):
    """The grader's create-time inspect is held to its init (``grader_init_problems``): an
    entrypoint, command, podman init or init bind other than the standard workload's fails the
    handoff before its init is protected, and the outcome names no grader posture."""
    document = created_document(_grader_arguments())
    edit(document)
    problems = handoff.grader_init_problems(document)
    assert any(word in problem for problem in problems), problems
    built = v5.variant_session("agent")
    posture = v5.grader_readback(
        built["session"], network_mode=f"ns:/run/netns/sbx-{KEY}"
    )
    assert any(
        word in problem
        for problem in handoff.grader_problems(posture, KEY, created=document)
    )
    protected = []

    async def protect():
        protected.append(True)

    outcome = asyncio.run(
        handoff.run_handoff(
            _context(tmp_path, [], built, created=edit, protect=protect)
        )
    )
    assert outcome["status"] == "failed"
    assert outcome["error_code"] == "grade_handoff_failed"
    assert outcome["grader_posture"] is None
    assert protected == []
    ss._grade_handoff_ok(
        {"stage": "outcome", "data": outcome}, built["session"], "grade_handoff"
    )


def test_the_handoff_protects_the_graders_init_once_it_reads_back(tmp_path):
    """Step 6: once the grader started and read back, its init (the shell and its idle sleep)
    is set out of the OOM killer's reach (sandboxd's ``protect_main``) before the outcome.
    """
    built = v5.variant_session("agent")
    log: list = []
    order = []
    context = _context(tmp_path, log, built)
    read_back = context.read_back

    async def reading():
        order.append("read_back")
        return await read_back()

    async def protect():
        assert any(name == "own" and arguments[0] == "start" for name, arguments in log)
        order.append("protect")

    context.read_back, context.protect_init = reading, protect
    outcome = asyncio.run(handoff.run_handoff(context))
    assert outcome["status"] == "completed", outcome
    assert order == ["read_back", "protect"]


def test_a_grader_init_left_unprotected_fails_the_handoff(tmp_path, caplog):
    built = v5.variant_session("agent")

    async def protect():
        raise RuntimeError("choom exited 1")

    with caplog.at_level("WARNING", logger="chutes_sandbox.openshell.handoff"):
        outcome = asyncio.run(
            handoff.run_handoff(_context(tmp_path, [], built, protect=protect))
        )
    assert outcome["status"] == "failed"
    assert outcome["error_code"] == "grade_handoff_failed"
    assert outcome["grader_posture"] is None
    assert "not protected from the OOM killer: choom exited 1" in caplog.text
    ss._grade_handoff_ok(
        {"stage": "outcome", "data": outcome}, built["session"], "grade_handoff"
    )


def test_the_handoff_context_requires_the_init_protection():
    """Step 6 is never skipped: a context without ``protect_init`` cannot be made."""
    with pytest.raises(TypeError):
        handoff.HandoffContext(  # type: ignore[call-arg]
            key=KEY, sandbox_id="s", stop_pair=None, stop_unit=None, store=None,
            own=None, workload_container="w", scratch=Path("/run/x"), runtime=RUNTIME,
            masks=MASKS, read_back=None,
        )  # fmt: skip


# The workspace of an image whose WorkingDir is its own directory --------------------------------


class TreePodman(FakePodman):
    """A store whose workload filesystem is a tree of files: the task image's (``image``)
    and the container's writable layer (``layer``: a path's new content, or None where the
    agent removed it). ``diff`` lists the layer as podman does (``A``, ``C``, ``D``),
    ``commit`` applies it over the image's files and ``save`` writes the result to the
    archive; another store's ``load`` reads that archive, and its ``create`` makes the
    grader's filesystem of the loaded image."""

    def __init__(self, name, log, *, image=None, layer=None, **kwargs):
        super().__init__(name, log, **kwargs)
        self.image = dict(image or {})
        self.layer = dict(layer or {})
        self.committed = None
        self.archive = None
        self.loaded = None
        self.grader_tree = None

    async def run(self, *arguments, timeout=None):
        if arguments[0] == "diff":
            self.log.append((self.name, arguments))
            parents = sorted({path.rsplit("/", 1)[0] for path in self.layer})
            lines = [f"C {parent}" for parent in parents]
            for path, content in sorted(self.layer.items()):
                code = "D" if content is None else "C" if path in self.image else "A"
                lines.append(f"{code} {path}")
            return Result(stdout=("\n".join(lines) + "\n").encode())
        if arguments[0] == "commit":
            tree = dict(self.image)
            for path, content in self.layer.items():
                if content is None:
                    tree.pop(path, None)
                else:
                    tree[path] = content
            self.committed = tree
        if arguments[0] == "save":
            self.log.append((self.name, arguments))
            target = next(a for a in arguments if a.startswith("--output="))[9:]
            self.archive = json.dumps(self.committed, sort_keys=True).encode()
            Path(target).write_bytes(self.archive)
            return Result()
        if arguments[0] == "load":
            source = next(a for a in arguments if a.startswith("--input="))[8:]
            self.loaded = json.loads(Path(source).read_bytes())
        result = await super().run(*arguments, timeout=timeout)
        if arguments[0] == "create" and result.rc == 0:
            self.grader_tree = dict(self.loaded)
        return result


TASK_FILES = {
    "/app/keep.txt": "kept",
    "/app/change.txt": "before",
    "/app/remove.txt": "removed by the agent",
    "/etc/hostname": "task",
}
AGENT_LAYER = {
    "/app/change.txt": "after",
    "/app/new.txt": "new",
    "/app/remove.txt": None,
    "/tmp/agent-tmp.txt": "tmp",
}


def test_a_working_dir_images_handoff_carries_the_agents_changes_and_removals(tmp_path):
    """An image whose WorkingDir, /app, is its workspace: no volume is exported, created or
    imported; the committed image, saved and loaded into sandboxd's store, is the grader's
    filesystem, so a file the agent changed under /app reads back changed there and one it
    removed is gone; the grader runs in /app. The WorkingDir is the task image's config's,
    read on sandboxd's own store."""
    built = v5.variant_session("agent")
    log: list = []
    store = TreePodman(
        "store", log, image=TASK_FILES, layer=AGENT_LAYER, mounts=CHANNEL_MOUNTS
    )
    own = TreePodman("own", log, working_dir="/app")
    outcome = asyncio.run(
        handoff.run_handoff(_context(tmp_path, log, built, store=store, own=own))
    )
    assert outcome["status"] == "completed", outcome
    ss._grade_handoff_ok(
        {"stage": "outcome", "data": outcome}, built["session"], "grade_handoff"
    )
    assert own.grader_tree == {
        "/app/keep.txt": "kept",
        "/app/change.txt": "after",
        "/app/new.txt": "new",
        "/etc/hostname": "task",
        "/tmp/agent-tmp.txt": "tmp",
    }
    assert "/app/remove.txt" not in own.grader_tree
    # The diff names the change and the removal.
    diff = sorted(
        ["C /app", "C /tmp", "C /app/change.txt", "A /app/new.txt", "D /app/remove.txt",
         "A /tmp/agent-tmp.txt"]
    )  # fmt: skip
    assert outcome["diff_entries"] == len(diff)
    assert outcome["diff_sha256"] == ss.sha256_hex(("\n".join(diff) + "\n").encode())
    assert ("own", ("image", "inspect", TASK_IMAGE)) in log
    assert not any(
        arguments[0] == "volume" for name, arguments in log if name in ("store", "own")
    )
    (create,) = [
        arguments
        for name, arguments in log
        if name == "own" and arguments[0] == "create"
    ]
    assert "--workdir=/app" in create
    assert not any(argument.startswith("--mount=type=volume") for argument in create)
    # Without a volume, the committed image's archive carries the workspace.
    assert outcome["workspace_sha256"] == ss.sha256_hex(store.archive)
    assert not (tmp_path / "handoff" / "grade-image.tar").exists()


def test_a_managed_workspace_is_still_exported_and_imported(tmp_path):
    built = v5.variant_session("agent")
    log: list = []
    outcome = asyncio.run(handoff.run_handoff(_context(tmp_path, log, built)))
    assert outcome["status"] == "completed", outcome
    commands = [arguments[:2] for name, arguments in log if name in ("store", "own")]
    assert ("volume", "export") in commands
    assert ("volume", "create") in commands and ("volume", "import") in commands
    (create,) = [
        arguments
        for name, arguments in log
        if name == "own" and arguments[0] == "create"
    ]
    assert "--workdir=/sandbox" in create
    assert (
        f"--mount=type=volume,source={handoff.GRADE_VOLUME.format(key=KEY)},"
        "destination=/sandbox"
    ) in create
    assert outcome["workspace_sha256"] == ss.sha256_hex(b"workspace tar")


@pytest.mark.parametrize(
    "working_dir, mounts, workspace",
    [
        ("", [WORKSPACE_MOUNT], ("openshell-sandbox-x-workspace", "/sandbox")),
        ("/", CHANNEL_MOUNTS + [WORKSPACE_MOUNT], ("openshell-sandbox-x-workspace", "/sandbox")),
        ("/sandbox", [WORKSPACE_MOUNT], ("openshell-sandbox-x-workspace", "/sandbox")),
        ("/app", CHANNEL_MOUNTS, (None, "/app")),
        ("/app/", CHANNEL_MOUNTS, (None, "/app")),
        ("/workspace/project", [], (None, "/workspace/project")),
    ],
)  # fmt: skip
def test_the_workspace_follows_the_images_working_dir(working_dir, mounts, workspace):
    assert handoff.workspace_of({"Mounts": mounts}, working_dir) == workspace


@pytest.mark.parametrize(
    "working_dir, mounts",
    [
        # A managed workspace without its volume, or with two.
        ("", CHANNEL_MOUNTS),
        ("/sandbox", [WORKSPACE_MOUNT, dict(WORKSPACE_MOUNT, Name="y-workspace")]),
        # A WorkingDir image with a workspace volume anywhere.
        ("/app", CHANNEL_MOUNTS + [WORKSPACE_MOUNT]),
        ("/app", CHANNEL_MOUNTS + [dict(WORKSPACE_MOUNT, Destination="/app")]),
        # A WorkingDir image with any mount at, over or under its WorkingDir.
        ("/app", CHANNEL_MOUNTS + [{"Type": "volume", "Name": "v", "Destination": "/app"}]),
        ("/app", CHANNEL_MOUNTS + [{"Type": "volume", "Name": "v", "Destination": "/app/data"}]),
        ("/app/src", CHANNEL_MOUNTS + [{"Type": "bind", "Source": "/x", "Destination": "/app"}]),
        ("/app", CHANNEL_MOUNTS + [{"Type": "bind", "Source": "/x", "Destination": "/"}]),
        ("/app", CHANNEL_MOUNTS + [{"Type": "tmpfs", "Destination": None}]),
        # A WorkingDir the driver refuses.
        ("app", CHANNEL_MOUNTS),
        ("/app/../etc", CHANNEL_MOUNTS),
        (None, CHANNEL_MOUNTS),
    ],
)  # fmt: skip
def test_a_workspace_off_the_images_rule_fails_the_handoff(working_dir, mounts):
    with pytest.raises(handoff.HandoffFailed) as refused:
        handoff.workspace_of({"Mounts": mounts}, working_dir)
    assert refused.value.code == "grade_handoff_failed"


def test_a_mount_beside_the_working_dir_is_not_over_it():
    mounts = CHANNEL_MOUNTS + [
        {"Type": "volume", "Name": "v", "Destination": "/application"},
        {"Type": "volume", "Name": "w", "Destination": "/ap"},
    ]
    assert handoff.workspace_of({"Mounts": mounts}, "/app") == (None, "/app")


@pytest.mark.parametrize(
    "store_mounts, own_kwargs",
    [
        # The image's config cannot be read on sandboxd's store.
        (CHANNEL_MOUNTS, {"working_dir": "/app", "fail": "image"}),
        # A WorkingDir image whose workload still has the workspace volume.
        (CHANNEL_MOUNTS + [WORKSPACE_MOUNT], {"working_dir": "/app"}),
        # An image without a WorkingDir whose workload has no workspace volume.
        (CHANNEL_MOUNTS, {"working_dir": ""}),
    ],
)
def test_a_handoff_whose_workspace_cannot_be_settled_fails_before_the_commit(
    tmp_path, store_mounts, own_kwargs
):
    built = v5.variant_session("agent")
    log: list = []
    store = FakePodman("store", log, mounts=store_mounts)
    own = FakePodman("own", log, **own_kwargs)
    outcome = asyncio.run(
        handoff.run_handoff(_context(tmp_path, log, built, store=store, own=own))
    )
    assert outcome["status"] == "failed"
    assert outcome["error_code"] == "grade_handoff_failed"
    assert not any(arguments[0] == "commit" for name, arguments in log)
    ss._grade_handoff_ok(
        {"stage": "outcome", "data": outcome}, built["session"], "grade_handoff"
    )


def test_a_workload_without_an_image_fails_the_handoff(tmp_path):
    built = v5.variant_session("agent")
    log: list = []

    class NoImage(FakePodman):
        async def run(self, *arguments, timeout=None):
            result = await super().run(*arguments, timeout=timeout)
            if arguments[:2] == ("container", "inspect"):
                (document,) = json.loads(result.stdout)
                document.pop("Image")
                return Result(stdout=json.dumps([document]).encode())
            return result

    outcome = asyncio.run(
        handoff.run_handoff(
            _context(tmp_path, log, built, store=NoImage("store", log))
        )
    )
    assert outcome["status"] == "failed"
    assert not any(name == "own" for name, arguments in log)


def test_the_grader_of_a_working_dir_image_has_no_volume_and_works_there():
    arguments = handoff.grader_create_arguments(
        KEY, "s-id", "localhost/chutes-openshell/grade:k", RUNTIME, MASKS,
        volume=None, workspace="/app", clear_labels=[],
    )  # fmt: skip
    standard.check_arguments(arguments)
    assert "--workdir=/app" in arguments
    assert not any(argument.startswith("--mount=type=volume") for argument in arguments)
    assert arguments.count(standard.RUNC_INIT_BIND) == 1
    assert handoff.grader_init_problems(created_document(arguments)) == []
