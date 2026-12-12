# The sandbox image class

The `sandbox` class runs attested, single-use sandboxes in confidential VMs (TDs) on Google Cloud,
for benchmark harnesses such as Harbor. On an isolated shape a VM runs one sandbox; on a shared
shape it runs up to `slots_max` sandboxes of one trust domain. chutes-vm-images builds the images
and holds this repository as its submodule `external/chutes-sandbox-runtime`. Paths under
`ansible/`, `tools/` and `guest-tools/` below are chutes-vm-images paths; `src/` and `tests/` paths
are this repository's unless named otherwise. [contract-labels.md](contract-labels.md) defines the
contract labels (`SL-07`, `SL-19`, ...).

| | |
|---|---|
| Variants | `sandbox-tdx-gcp`: GCP Intel TDX, Model A, `c3-standard-4` (isolated) and `c3-standard-8` with its scratch data disk (shared, the `pd1` topology). `sandbox-snp-gcp`: GCP AMD SEV-SNP (N2D, Milan), Model A, `n2d-standard-4` (isolated) and `n2d-standard-32` with its scratch data disk (shared). One image and one release per TEE for both shapes |
| Inventories | `ansible/guest/inventory.sandbox-tdx-gcp.yml` and `ansible/guest/inventory.sandbox-snp-gcp.yml` (`sandbox_node: true`, one prediction row per shape, `["4=c3-standard-4", "8=c3-standard-8:pd1"]` and `["4=n2d-standard-4", "32=n2d-standard-32"]`, the shared shape's slot ports `chutes_ingress_slot_tcp` 8100-8116 and 8100-8180 (member v2's 17 and 81 slots), a 31744 MiB dm-verity scratch partition, at most 64 GiB). The shared TDX row names the `pd1` topology, so its RTMR0 is predicted over `tdx-c3-standard-8-pd1` with the `tdx-c3-standard-8-acpi3-pd1` alternative; the prepared provenance holds both rows (`guest-image-provenance.py --gcp-topology all`), and `render_pin_set.py` renders one pin per shape in the TEE's one release. The `-vms` site inventories carry the same rows and slot ports; whether shared mode is offered is the sandbox API's setting. The SEV-SNP inventory also sets the platform policy its provenance signs: `snp_processor_model` Milan, `snp_guest_policy` 0x30000, `snp_expected_vmpl` 0, `snp_min_tcb` bootloader 4, tee 0, snp 29, microcode 222. The role refuses a sandbox SEV-SNP build that leaves any of the four unset, empty or null |
| Role | `ansible/guest/roles/sandbox-node`, included by one guarded play of `cpu-tee-vm.yml` |
| Packages | `src/chutes-sandbox` (agent side), `src/chutes-sandboxd`, `src/chutes-sandbox-egress`, `src/chutes-sandbox-member` (memberd, shared shapes only), `src/chutes-sandbox-common` (shared modules), installed under `/opt/chutes-sandbox` |
| Contracts | SL-07 `start_sandbox` and the shared member's commands (`tests/fixtures/sandbox_start_v4.json`: start payload v3, runtime policies v2 and v3, `claim_member`, `release_slot`, `release_member` and the seventeen failure codes), SL-08 sandboxd and memberd API (`src/chutes-sandboxd/API.md`), SL-09 evidence, session and record v4 for every role and both classes of shape, member session and member ledger v1 (`chutes_sandbox_common/sandbox_session.py`, `tests/fixtures/sandbox_session_v4.json`, `tests/fixtures/sandbox_member_v1.json`), SL-11 pin set v2 (`src/chutes-sandbox/tools/render_pin_set.py`, `tests/fixtures/sandbox_pin_set_v2.json`), SL-12 egress plan (`chutes_sandbox_common/sandbox_egress_plan.py`) |

Bare-metal sandboxes are not built.

## Build

The class is built like the GCP TDX and SEV-SNP images (chutes-vm-images' `docs/building-images.md`
and `docs/gcp-images.md`), with its own inventory per TEE, from a committed tree.
`tools/sandbox-image/build.sh` runs that build on a builder:

```bash
build.sh --tee tdx|sev-snp --source DIR --out DIR \
  {--site vms [--variant openshell] | --overlay FILE [--overlay FILE ...] [--extra-var NAME=VALUE ...]} \
  --python-archive FILE --firmware-index FILE --reference-build FILE \
  [--prediction-rows JSON] [--timeout DURATION] [--dry-run]
```

The script holds no stack value: every one is passed as an argument (overlays, inputs). It checks
the checkout clean before and after the build. `--tee` selects the inventory, the output environment
(`sandbox-gcp-tdx` or `sandbox-gcp-snp`) and the default prediction rows (the inventory's shapes).
`--dry-run` prints the checks and the `ansible-playbook` command, and builds nothing. The role
installs the RTMR3 drop-in on TDX only (SEV-SNP has no RTMRs; its image identity is the GCE vTPM's
PCRs) and loads `sev-guest` at boot on SEV-SNP.

A build without `--site` takes two overlays: the validator identity overlay, then the sandbox
endpoints overlay. The sandbox endpoints overlay carries `sandbox_platform_endpoint_names`,
`sandbox_platform_endpoint_cidrs`, `sandbox_dns_upstreams`, `sandbox_mirror_endpoint` (an
IPv4 `ADDRESS:PORT`: the agent routes to that address to find its own, so no stack address is in
the code), `sandbox_api_endpoint` (sandbox-api's VPC listener, `ADDRESS:PORT`, which only a
runner TD's relay reaches) and `chutes_sandbox_client_cert_src` (the public sandbox-api client
certificate). The role refuses a build whose platform endpoints do not cover the managed-control
origin, the validator socket origin and registry, `metadata.google.internal` and the mirror
endpoint, and it installs nothing that starts at boot: the agent starts the per-sandbox units.
The repository's fixtures use neutral values (`198.51.100.10`, `sandbox-api.example`).

A site build (`build.sh --tee tdx|sev-snp --site vms`, the vms.chutes.ai sandbox component) takes no
overlay, no extra var and no prediction rows: its inventory, `inventory.sandbox-tdx-gcp-vms.yml` or
`inventory.sandbox-snp-gcp-vms.yml`, commits the identity, the trust files (the site's public files
under `guest-tools/sbx-site-trust/`), the endpoints and the prediction rows (its twin's), so the
build identity records `dev_identity: false`. The staged inputs (the CPython archive, the firmware
index, the reference build) pass only as data held to their forms, so none can add or override an
ansible variable. Its output environment is the class's with `-vms`.

## How a sandbox runs

1. sandbox-api sends `start_sandbox` over the agent channel. The agent checks the closed payload
   (start payload v3: its server id, measurement name and enrollment generation, the measured
   mirror, the static runtime policy, the egress plan, the baked client certificate, and the
   isolated `boundary`) and the measured `platform-shapes.json` row for the TD's CPU count
   against the TD (its TEE from the guest's device nodes, its vCPUs), takes the TD's single use
   atomically, pulls the task image by digest from the mirror without any credential (TLS trusts
   the baked validator CA through `certs.d`), creates the sandbox's cgroup, storage, network
   namespace and container, reads everything back, and signs session v4 with the boot key: its
   `platform` block, the `resources` it read back and its isolated `boundary` are part of it.
   Any failure answers `failed` with a closed code and powers the TD off 10 s later.
2. `sandboxd` serves `https://<member>:8002` with TLS 1.3 and a pinned client certificate,
   using the serving leaf S that the boot key signed. It records every operation, reads
   included, before it takes effect, in one hash chain signed with the transcript key T; its
   first record, `open`, carries its isolation self-check. It captures the output of background
   processes (at most 32 live at once) outside the container and records each one's
   `process_exit`.
3. The egress service starts fenced and takes phases only from sandboxd. It resolves allowed
   names to synthetic addresses, admits TCP only through an SNI/Host-checked broker that resolves
   over DNS-over-TLS to pinned resolvers, refuses platform endpoints under every rule, and has
   sandboxd record each connection before any byte reaches the destination.
4. A close (requested, or the TD's own for the bootstrap deadline, a failed begin, the lifetime
   or SIGTERM) ends the transcript with a close accept and its outcome. The TD stays up for
   record sync until the VM is deleted. A `POST /close` that arrives while the TD's own close runs,
   or after it, waits for that close (at most 96 s) and answers its `{close_seq, head_sha256}` as a
   completed close does, recording nothing; past the bound, unless that outcome is already recorded,
   it is 409 `sandbox_not_running`, and sandbox-api then syncs until the TD's close outcome is
   stored.

## The runner role

A run's runner executes in a TD of this class started in role `runner` (session v4, always an
isolated VM): the same image, the same agent, sandboxd and egress service, gated by role so that
the console, agent and grader roles get no R, socket or relay (the session's runner-only keys are
null in them).

- **Start.** sandbox-api sends payload v2 (`role: "runner"`, `run_id`, `run_spec_sha256`, the
  registered runner image, an empty `process`, `tmpfs`, the runner plan). The agent pulls the
  image, generates the key-release key R besides T and S (staged to sandboxd only), creates
  the runner posture (read-only root, `/work` tmpfs, no capabilities, `no_new_privileges`, the
  measured seccomp profile, a fixed entry, user, workdir and environment, one bind of the SL-19
  socket directory), adds the relay rule to the namespace table and signs the session, which
  names R's public key and the measured `egress.api_endpoint`. The container does not run yet.
- **Begin.** sandbox-api seals `{credential, provider, provider_key}` to R and sends it in
  `begin`. sandboxd opens it once, records only its digest, starts the container and then
  serves SL-19 (`/run/chutes-runner/sandboxd.sock` in the container): the handover once (the
  session, the API URL and the API's CA, the platform endpoints, the credential and the
  provider key), then the runner's records, which sandboxd signs in the TD's one chain after
  checking only their envelope and legal order. Every data endpoint of sandboxd answers 409
  `role_refused`; the runner reaches sandbox-api only through the relay
  (`127.0.0.1:15002` in its namespace, to the one measured endpoint, each connection recorded
  before any byte) and its model provider only through the broker (the runner plan).
- **The runner plan** (`runner_plan`, one `agent` phase, rules sorted by host, each on 443) is
  per provider: a `chutes` run allows `api.chutes.ai`, `api.trustedservices.intel.com`,
  `certificates.trustedservices.intel.com`, `llm.chutes.ai` and `nras.attestation.nvidia.com`,
  so the runner VM fetches Chutes' measurement list, the instance evidence and listing, NVIDIA's
  GPU verdict and Intel's DCAP collateral itself and invokes the model over its own TLS;
  an `openrouter` run allows `openrouter.ai`; an oracle run allows
  nothing. sandboxd and the session checks accept exactly one of these three plans, and only for
  role `runner`; the console, agent and grader roles keep sandbox-api's per-set plan. A `chutes`
  runner session with any other plan, such as `llm.chutes.ai` alone, does not validate.
- **Finishing.** If the runner exits, sandboxd records `runner_exit {cause: "exited"}`, settles
  every runner call still open as `outcome_unknown`, and closes the transcript itself
  (`runner_exited`). A requested close, the lifetime or SIGTERM first records the close accept,
  stops the container (SIGTERM, 10 s, then a kill; at once on SIGTERM), records
  `runner_exit {cause: "close"}` and settles the open calls. In both cases the TD is **not**
  powered off: `/session`, `/state`, `/records` and `/egress` keep answering until sandbox-api
  has synced the chain and deletes the VM.
- **The bootstrap path.** The guest agent keeps its measured enrollment and control path
  (validator socket, registry, managed-control URL) in the TD's root namespace, as in every
  sandbox, so it is part of the TCB. The runner container has no access to it: its namespace holds
  `lo` only, and it gets no bootstrap credential and no metadata. The runner plan bounds the
  runner's own traffic (the relay and the plan's hosts), not the TD's bootstrap traffic.

## Shared VMs

One image per TEE carries both classes of shape: its measured `platform-shapes.json` lists the
TEE's shapes, and the agent picks the row for its CPU count. On the 4-vCPU shapes a VM runs one
sandbox, as above ("Isolated VM"). On a shared shape (`c3-standard-8` with its data disk, or
`n2d-standard-32`) a VM hosts up to `slots_max` containers of one trust domain ("Shared VM").
If any of them escaped its container, it could reach all of them, including later ones; the VM's
attestation shows what booted, not that no escape happened. Shared mode is off unless sandbox-api
offers it; nothing in the image turns it on.

1. **`claim_member`** (once per VM): the agent checks the claim, KSM off, the data-disk scratch
   (its size, and inodes for every slot at its inode limit and the image store), starts and
   sizes the control and egress slices for the shape (each slot's egress service later gets its
   own `MemoryMax`, so a broker over its limit is killed alone), prepares the member image store
   and detects its lower-layer mode (podman's `Supports shifting` for the store: `idmapped_shared`
   when it shifts, the slots then sharing the store's read-only layers, else `per_slot_copy`; the
   build measured the image's expected mode the same way and its release declares it, and
   sandbox-api refuses a member whose signed mode differs at its claim),
   generates the ledger key L and memberd's serving key, signs the member session and memberd's
   leaf with the boot key and starts memberd, which appends `member_open` (the self-check, KSM, the
   shape, the thread-sibling map, the lower-layer mode, the trust domain and the container
   runtime). The VM never serves another domain. Every claim signs member session v2: it names
   the member's container runtime, `runc` or `gvisor` (the claim's optional `oci_runtime`;
   "The gVisor runtime" below), fixed for the VM's life, and memberd's records name it too
   (`member_open`, every `slot_open` and `slot_prepare`, member record v2).
2. **`start_sandbox`** (start payload v3 with a `shared_vm` boundary): the agent refuses an
   isolated start, a runner, a class the shape does not offer (`class_refused`), a start before
   the claim (`member_not_claimed`), another domain (`domain_mismatch`) and a slot that does not
   fit (`slot_unavailable`: no oversubscription of CPU groups, memory or the scratch; a
   quarantined slot stays counted), with nothing appended. Otherwise it prepares the slot (its
   CPU group and class quota, its own host uid range, its own project quota on blocks and inodes,
   its own network namespace and egress plan, the image from the member image store; the slot's
   `podman create` runs without `CAP_SYS_RESOURCE`, so what it writes is held to that quota,
   inodes included, and on a `per_slot_copy` member that is the image's copy, refused for an image
   the class cannot hold; on an `idmapped_shared` member no copy is made; the slot's other podman
   calls, its read-back and its teardown's `rm` among them, keep the capability, so a teardown
   works when the workload has filled the slot's limits), signs
   session v4 over memberd's current head and has memberd append `slot_open` on that head
   (compare-and-append; it names the slot's inode limit and the CPUs the control and egress slices
   run on, which must be the control CPUs), then starts the slot's sandboxd on port `8100 + index`.
3. **The slot's close** kills the container and confirms its exit before it reads memberd's head
   and records `cotenancy`, so every sandbox that ran in the VM before or during the container's
   life is in its co-tenant set.
4. **`release_slot`** tears the slot down and appends `slot_close` (with the egress slice's OOM
   counters); a slot whose teardown failed is quarantined for the rest of the boot.
   **`release_member`** stops every slot, seals the ledger with `member_close` and powers the VM
   off. An agent restart after a claim seals the
   ledger `agent_restart` and powers off. memberd never restarts; if it fails, the VM powers off.

The image's ingress policy accepts each slot's port (8100-8116 on TDX, 8100-8180 on SEV-SNP) and
memberd's 8001 on the NIC, as it accepts the validator ports, on an image with a shared shape
only: its inventory sets `chutes_ingress_slot_tcp` with the shared row, and the build refuses a
range that does not match the image's shapes. The slot indexes stop below `slots_max` (17 and 81).

**Reserves.** Each slot's egress service has its own memory cap of 256 MiB
(`SLOT_EGRESS_BYTES_V2`, the egress broker's computed bound with margin), set on the slot's egress
unit when it starts; the egress slice's cap is `slots_max` times that. Each slot's sandboxd has a
control reserve of 240 MiB (`SLOT_CONTROL_BYTES_V2`, the shared-slot sandboxd's budget below).
`chutes-control.slice`'s `MemoryMin` and `MemoryMax` are 4 GiB plus `slots_max` times that
reserve. The shape's reserved memory is 4 GiB plus `slots_max` times the per-slot overhead (the
control reserve plus the egress cap):

| | TDX `c3-standard-8` | SEV-SNP `n2d-standard-32` |
|---|---|---|
| Per-slot overhead | 496 MiB (240 + 256) | 496 MiB (240 + 256) |
| `slots_max` | 17 | 81 |
| Reserved memory | 13,136,560,128 B | 46,422,556,672 B |
| `chutes-control.slice` | 8,573,157,376 B | 24,679,284,736 B |
| Slot ports | 8100-8116 | 8100-8180 |
| Small slots admitted (MemTotal at 97.5% of nominal) | 17 | 81 |

**Slot memory.** A slot's cgroup has its class's memory as `memory.max` (small 1 GiB, medium
4 GiB, large 10 GiB), and that is its only memory bound: `memory.high` is `max` (written and read
back with the slot's other controls), so nothing throttles a slot below its class's memory. **A
memory overrun is OOM-killed at once, as under Docker**: there is no swap, and a workload that
allocates past its class's memory, in one allocation or step by step, meets the slot's OOM killer.
Heavy disk writes are held by the member's dirty page limits instead: the claim sets
`vm.dirty_bytes` to 64 MiB and `vm.dirty_background_bytes` to 16 MiB and reads both back, and the
kernel holds each cgroup's dirty and writeback pages to its share of them (the bytes scaled by the
cgroup's memory over the member's), so a writer in a small slot is paced at the disk's speed, and
the slot's page cache, which fills it to `memory.max` like any container's, is always clean enough
to reclaim. The session's `resources`
block names `memory.max` only; the member gate requires every slot's `memory.high` to read `max`,
no OOM kill in any slot under its load, and the member's dirty limits.
**The OOM victim is the workload's process, as under Docker:** sandboxd's podman processes and the
`conmon` they start run at `oom_score_adj` -1000, the container is created at 0
(`--oom-score-adj=0`, read back), which runc gives every exec, and a runc container's own init (the
shell that runs the idle `sleep infinity`, the container's main process, and that sleep, its one
child, never the workload's) is set to -1000 in begin and read back (sandboxd runs util-linux's
`choom` as a helper; begin fails closed without it). So in a runc slot the kernel kills a workload
process (its exec ends with signal 9, the slot's `oom_kill` count 1) and the sandbox keeps running.
In a gVisor slot the workload's memory is the Sentry's, so the Sentry is the victim and the whole
sandbox ends; sandboxd sees its container's main process end, closes the sandbox itself
`container_exited`, and sandbox-api marks it failed (error details `reason: sandbox_exited`, with
the slot's `oom_kill` count).

**A container that ends by itself.** Whenever a sandbox's container main process (a runc
container's init, a gVisor slot's Sentry) ends by itself after a completed `begin`, sandboxd closes
the sandbox itself with the reason `container_exited`. The close's outcome still carries the slot's
`work_events` (`oom_kill`). The reason appears in v4 sandbox chains (runc, isolated or shared) and
in gVisor chains, a self close after a completed begin; runner TDs (`runner_exited`) and the
OpenShell variant (`gateway_lost`) are not watched this way. `monitor_lost` keeps its other uses
(SIGTERM, an agent restart, the variant's lost stack). A shared member's ledger is unchanged: its
`slot_close` names the close outcome's link, not its reason.

**A full transcript.** An operation that arrives with the store at its reserve line, or
whose accept would cross the records' line, is refused before any record with 409 `transcript_full`.
It is not retryable: a transcript's room is never freed, though the close is still recorded. Every
other refusal before any record keeps `transcript_unavailable`.

A runc slot's session stays v4: its signed `resources.control_reserve.memory_bytes` is its member
version's reserve, which names the version.

**A shared slot's sandboxd** runs within its share of `chutes-control.slice`:
- **Records:** kept in memory, charged at their memory cost, at most 128 MiB.
- **Outputs, uploads and file puts share the slot's quota.** Outputs (at most 512 MiB) and spooled upload bodies are
  on the slot's own disk, in a directory of its store on the encrypted scratch, inside the slot's project quota.
  sandboxd runs as root but drops `CAP_SYS_RESOURCE` from its own capability sets at the start of `main`, before any
  thread, and refuses to serve if it still holds it (`chutes_sandboxd.capabilities`; the agent reads the running
  unit's sets back beside its `MemoryMax`), so the kernel holds its own writes to the slot's quota. A workload that
  fills its quota therefore only affects its own outputs and uploads, cleanly: an upload the spool cannot take is 413
  `payload_too_large`.
- **Command output at a full disk.** As under Docker, command output still comes back when the sandbox's disk
  is full. An output write that meets the full quota or disk is undone on the disk (a stored output's file always
  holds exactly the bytes its sha256 names) and the output moves into memory: a file in sandboxd's own tmpfs, its
  bytes from the disk copied over and the disk file removed. Outputs kept in memory are charged at their memory cost
  (whole 4 KiB pages and 4 KiB per file for its kernel objects) within the 128 MiB records
  budget, at most 32 MiB of it in all, so the slot's sandboxd stays within its 240 MiB. They are recorded and served
  like any other output. Only an output past that cap (or the records' line) stops its stream as at the outputs' line:
  an exec ends `output_limit_exceeded`, a read `transcript_unavailable`, and what was stored stays whole. An isolated
  sandbox's outputs are in its sandboxd's tmpfs already, off the workload's disk.
- **The podman exemption:** the bounding set keeps the capability, so podman's commands keep it for their small
  state writes (its SQLite state DB and c/storage's JSON in the slot's store), which a full slot must
  still allow for exec, inspect, kill and the close. A put's copy into the container (`PUT /files` and `PUT /tar`:
  runc's `podman cp`, gVisor's extracting exec) writes the workload's data, so it runs without the capability (its
  child drops it from its bounding set before exec): the kernel holds it to the slot's
  quota, and a copy that meets the quota fails 413 `payload_too_large` with nothing of the body recorded (podman's
  state transaction rolls back; its next command works). Before every put sandboxd also checks the slot project's
  room (`statfs` of the slot's store reports its project's limit and use), less what the puts in flight hold, and
  refuses 413 before any record when the body would not fit: a put needs its bytes (a tar's expanded members),
  4 KiB and an inode for each file, and 256 KiB and 16 inodes besides. No slot passes its quota by more than
  podman's state writes, and the shared scratch cannot overfill.
- **JSON request bodies:** at most 2 MiB each (`JSON_BODY_BYTES`; a close 64 KiB), refused by `Content-Length` before
  they are read, read into one buffer and held in a 16 MiB budget at what reading, parsing and keeping them costs
  (`app.json_cost`), until the operation they start has ended; past it 429 `too_many_operations`, and a body that
  could never fit 413 `payload_too_large`, both before any record. A shared slot refuses the OpenShell routes before
  reading.
- **Connections:** their kernel buffers are charged to the unit, so each connection's receive and send buffers are
  held to 256 KiB (`SHARED_SOCKET_BUFFER_BYTES`, set on the listening socket) rather than TCP's autotuned 6 and 4 MiB,
  and at most 32 connections are served at once (`SHARED_CONNECTIONS_MAX`; one more is closed before any byte is
  read). sandbox-api, the one client, pools at most 8 a sandbox (its control and operations pools, 4 each).
- **Startup:** sandboxd returns the memory its imports freed before it serves.
- **Budget:** 64 MiB of process, 128 MiB of records, 20 MiB of uploads in hand, 16 MiB of JSON bodies and a 12 MiB
  margin: 240 MiB in all.
- **Enforcement:** at a member v2 slot's start, the agent sets the budget as the slot's sandboxd unit's `MemoryMax`
  (`systemctl set-property --runtime`, read back, as for each egress instance), so a sandboxd over it fails its own
  sandbox closed. `chutes-control.slice` is capped at its `MemoryMin`, so the slots' sandboxds never grow into the memory
  the slots' containers are sized for; it is set for a member v2 only (every claim), and a member v1 is refused.
- **After a sandboxd is killed:** its egress service fences for the sandbox's life (the link is lost) and the
  container keeps running, fenced, until sandbox-api releases the slot.
- **Isolated sandboxes** keep a 1 GiB store on the unit's tmpfs and `MemoryMax=2516M`, with the same 2 MiB JSON
  bodies within a 64 MiB budget; an OpenShell policy revision (`POST /openshell/policy`, published up to 4 MiB) is
  read up to 4.5 MiB.

**The slot-overhead gate.** `src/chutes-sandbox/tools/measure_slot_overhead.py --member-version 2
--oci-runtime runc|gvisor` measures the per-slot memory overhead and the control-CPU budget on a
development build with every slot the slot table admits live (17 small slots on TDX, 81 on SEV-SNP;
never `slots_max`), cold and prepared (`chutes-sandboxd-warm@`) alike; `chutes_sandbox.overhead`
decides it. Each sandboxd unit is held to its control reserve, which its page cache fills, so the
gate reads its `memory.events` `oom_kill` (none, and none in `chutes-control.slice`) and its
`memory.stat` `anon`, the most seen over the run, within the reserve; its `memory.peak` and reclaim
count (`max`) are reported. It also reads each slot's own `memory.high` (`max`) and
`memory.events` `oom_kill` (none under the run's load) and the member's `vm.dirty_bytes` and
`vm.dirty_background_bytes` (the claim's). The gate fails when fewer slots than the planned figure
(the small slots admitted at 97.5% of nominal memory: 17 on TDX, 81 on SEV-SNP) are live, and a
gVisor member's run also fails when a runsc process is outside its slot's cgroup or the slots' host
task limits pass the member's `kernel.pid_max` or `kernel.threads-max`.

## The gVisor runtime

A direct trust domain may choose `container_runtime: "gvisor"`.
Every container in that domain's Shared VMs then runs under gVisor (runsc), a user-space kernel
between the container's processes and the VM's kernel: it implements the system calls a container
makes and itself makes a narrower set of calls to the VM's kernel. It narrows what a container can
reach in the VM's kernel; it is not a boundary between the domain's containers ("Shared VMs"
above). Network connections are still made by the VM's kernel, through the sandbox's egress
allowlist. Isolated VMs, the OpenShell variant and hosted runs use runc.

- **Where it is fixed.** Every standard member image carries both runtimes. A member's runtime is
  fixed at its claim and signed in its member session v2 (whose sha256 the member quote's nonce
  covers) and in every `slot_open` and `slot_prepare`: a gVisor member never runs a runc container,
  and the reverse. A gVisor claim is refused (`runtime_refused`) on a run or trial domain and on an
  image without the measured runtime file; a start that names another runtime than its member's is
  refused `runtime_refused`, with nothing appended.
- **The measured runtime file** `/etc/chutes-sandbox/oci-runtime-gvisor.json`
  (`chutes.sandbox-oci-runtime.v1`, written at build by `tools/build_oci_runtimes.py`): the pinned
  release (`release-20261116.0`), the tarball's sha256 and published sha512, `runsc` and its six
  `gvisor-bin/` sidecars by sha256 (`runsc-fd-parking`, a full-root helper with no seccomp, is never
  installed), the flags `--platform=systrap --network=host --oci-seccomp --overlay2=none`, the host
  task constants, the exec-identity wrapper, the gVisor seccomp profile, the canonical sha256 of
  the `linux.seccomp` podman writes for it, the files helper and the mask form. Its sha256 is the
  member session's and the session's `oci_runtime.config_sha256`; the release provenance signs the
  same digests (`sandbox_oci_runtimes`), and a shared pin of that release names
  `oci_runtimes: ["gvisor", "runc"]`, which sandbox-api reads as a member v2 release. Only the
  signed block marks a release member v2: a release without it renders no `oci_runtimes` (member
  v1), and `render_pin_set.py` refuses a stated member version that disagrees with the provenance.
- **The posture.** Every podman call of a gVisor slot carries `--runtime=runsc` and the measured
  flags as podman's own global flags; a create argument naming a runtime is refused. The create
  differs from a runc slot's in exactly these ways: the seccomp profile is the gVisor slots' own
  (the image's runc profile with `clone` and `unshare` refused EPERM under `CLONE_NEWUSER` and
  `clone3` ENOSYS, because gVisor implements user namespaces itself and never reads
  `kernel.unprivileged_userns_clone`); the device masks are empty read-only tmpfs mounts (runsc
  ignores `--security-opt=mask=`); the measured busybox's directory (the busybox alone) is bound
  read-only at `/.chutes-sandbox`, so the helper's path sits on a mount point the workload cannot
  rename or plant into, and an image that already has `/.chutes-sandbox` is refused; `/tmp` is a
  directory in the slot's store, under its project quota (gVisor's own `/tmp` is memory); and
  `--pids-limit` and the slot cgroup's `pids.max` are the host
  limit, 64 plus 3 per allowed process (3,136, 6,208 and 12,352 for small, medium and large),
  because gVisor's own threads are host tasks of the slot. The read-back adds `.OCIRuntime runsc`,
  the container's OCI config (the tmpfs masks, each read-only, and the seccomp digest), the host
  limit and the two binds; the posture group reads `sandbox-posture-gvisor-v1`. sandboxd's units
  set `LimitNOFILE=1048576` and `LimitNPROC=infinity`, because the Sentry and gofer inherit the
  rlimits of the podman start that starts them, and `MemoryMax=2516M` for sandboxd itself (on
  every sandbox, from its constants in `chutes_sandboxd/memory.py`: the 1 GiB store, whose
  records are charged at their memory cost, 16 uploads of one 64 MiB buffer each, 64 MiB of
  JSON bodies, the process and a margin; outputs go into the store as they arrive and bodies are
  sent from it).
- **The session** is v5 with `sandbox_variant: "standard"` and the `oci_runtime` block (the
  release, the runtime file's and its binaries' digests, systrap, host networking, no overlay,
  `oci_seccomp`, the masks and their digest, both seccomp digests, the host task limit and the
  files form); its record chain is v5, and the `begin` outcome carries `runtime_probe`.
- **sandboxd.** sandboxd reads the runtime from its signed session and loads the runtime file it
  names. An exec's root is runsc's internal PID record for that exec (the wrapper adds
  `--internal-pid-file` to conmon's `runsc exec`; sandboxd reads it while the exec runs), found by
  the exec's own token, as a runc exec's is (the wrapper writes the token beside
  conmon's pid file), so two execs not seen at once are each found and killed; its tree
  is read from `runsc ps` and killed with `runsc kill`, children first, and a background child keeps
  the exec's process group. Files move by `busybox tar` through `podman exec` as root inside the
  sandbox, with owners set to 0:0 on extract; the helper runs with no environment, and sandboxd
  reads the tar it writes as untrusted (each extended header at most 64 KiB, at most 65,536
  members, no absolute or `..` name, no member placed under a symlink). In every sandbox, a
  `GET /tar` takes at most 65,536 members and, in an isolated sandbox, at most 16 MiB of member
  and link names in all, two such operations at a time (a third is refused `too_many_operations`);
  in a shared slot its names are counted at 512 bytes a member plus three
  times their bytes, up to 4 MiB in all, about 6,600 members of typical 40-byte names; a tree past
  either limit is refused `payload_too_large`, the message naming the limit.
  sandboxd's own execs start
  under the process tree's lock with their roots registered, so no API exec is confused with them;
  while an API exec runs whose root was not seen, none starts and a file operation fails
  `transcript_unavailable`.
  Before the sandbox runs, a begin probe checks the
  Sentry's seccomp mode, `no_new_privs`, uid, cgroup and network namespace (its sockets live in
  the slot's fenced namespace), and then, inside as uid 65534, seccomp mode 2, a refused
  `unshare -U`, empty masks and absent `/proc` masks; a probe that fails ends the sandbox before
  any operation.
- **What software may notice.** The kernel version reads `4.19.0-gvisor`; `/proc` and `/sys` show
  less (no `/proc/pressure`, a cgroup v1 view under `/sys/fs/cgroup`); Landlock is not available;
  AMX is not available on Intel TDX (CPUID still lists it, but the kernel request is refused);
  Docker does not run inside the sandbox; `/tmp` counts against the sandbox's disk quota, and its
  file pages still count against the sandbox's memory; gVisor's own processes use part of the
  slot's memory; and when the sandbox reaches its process limit, the sandbox ends (gVisor enforces
  no in-sandbox process limit a workload cannot get around). Symlink mtimes are not kept on
  extract. Process- and system-call-heavy work runs slower than under runc.

## The OpenShell variant

The variant (`sandbox_variant: "openshell"`; session v5) runs a per-sandbox Podman service in the
sandbox's egress network namespace (`podman-service-v1`). The variant is its own image
(`inventory.sandbox-openshell-tdx-gcp-vms.yml`: the TDX site image with the `sandbox-node` role's
`tasks/openshell.yml`, the isolated c3-standard-4 shape only, NVIDIA's telemetry name among the
platform endpoint names, and its own release label), built only by `build.sh --tee tdx --site vms
--variant openshell` (output environment `sandbox-openshell-gcp-tdx-vms`, every site-build rule
kept). The standard image is unchanged.

- **The image.** OpenShell v0.1.10 as published at `github.com/ai-openshell/openshell`: the four
  x86_64 tarballs and their checksum files checked against the pin
  (`chutes_sandbox.openshell.release`, the role's `sandbox_openshell_assets`), each unpacked binary
  checked against its pinned sha256 and installed under `/opt/chutes-openshell/bin`; the
  supervisor and runtime images built offline, one deterministic layer each
  (`chutes_sandbox.openshell.images`), each written to its own byte-reproducible OCI archive
  (`/opt/chutes-openshell/images/runtime.tar` and `supervisor.tar`), whose sha256 and image id
  `/etc/chutes-sandbox/openshell/images.json` pins; the two per-sandbox unit templates. The image
  carries no podman store and nothing runs podman at build (a store loaded at build is not
  reproducible: the overlay driver's random short names, load times and lock tokens differ between
  two builds), so there is no `/var/lib/containers` in it. The build refuses a Google guest or
  OS Login package, a network name-service source and swap (see the name service below).
- **A start** (start payload v4: v3 plus `sandbox_variant` and sandbox-api's `openshell` block:
  the policy, its received and compiled digests, the providers with their profiles, the fence
  `{derivation, plan_sha256}`, the telemetry names its fence denies, and for a run's hosted agent
  sandbox the relay `{address, issuer_spki_sha256, name, port}` with the runner's relay root and
  the admitted runner session with its signature (`relay_runner_session`); a direct console
  sandbox or a run's hosted agent sandbox, never a grader): the TD
  compiles the policy and derives the fence `openshell-endpoints-v1`
  (`chutes_sandbox_common.openshell_policy`; a hosted agent compiled with `hosted=True`, its one
  provider `run-relay`, its fence the egress plan v2 with the relay and the run's grading rules),
  which must equal the start's egress plan, and holds sandbox-api's block to its own compile (the
  two digests, the fence, the relay, and `ss.check_relay_binding`: the runner session is a
  variant runner of the sandbox's own run, signed by its boot key, the bundle is the relay root
  it names and the relay names that root; a telemetry name the TD's fence does not deny refuses
  with `openshell_telemetry`); gives a hosted agent's gateway that relay root as the supervisor's
  `additional_ca_bundle`; loads the two archives into a fresh OpenShell image store of the sandbox
  (`/run/chutes-sandbox/<id>/openshell/images`, root-only, refused if it exists, its podman
  processes in the sandbox's cgroup): both archives are held to `images.json` (exactly the two,
  each root's regular 0444 file with its pinned sha256; the build runs the same check) before
  podman reads either, and the store must then hold exactly the two pinned image ids, each under
  its reference (`openshell_release` otherwise; `openshell_unavailable` for a store that cannot be
  made or a failed or timed-out load); the Podman service reads that store and the sandbox's own
  store as read-only additional image stores, the gateway's unit cannot see it, and the close (or a
  failed start's cleanup) removes it once the units are stopped; writes the
  per-sandbox configuration under `/run/chutes-sandbox/<id>/openshell`; reads the gateway unit's
  environment back and refuses
  unless `OPENSHELL_TELEMETRY_ENABLED=false` is there exactly; starts a rootful
  `podman system service` inside the sandbox's egress netns (its own `containers.conf`: the
  workload seccomp profile, no default capabilities or sysctls, the runtime policy's pids limit,
  bounded k8s-file logs, one precreate hook that adds the device masks, the app CPUs, the
  workload's swap equal to its memory and the supervisor's fixed limits) and the TD-local gateway
  there (mTLS, `gateway_jwt`, no unauthenticated user, its state on `/run`; a `Type=exec` unit, so
  the start reads the gateway's own process; its `XDG_DATA_HOME`, where the Podman driver caches
  the runtime binary it bind-mounts into the workload, set by a per-sandbox drop-in to
  `xdg-data` on the sandbox's own OpenShell store, because `/run` is `noexec`); refuses again
  unless the gateway process carries the setting and that directory; waits (bounded, 30 s) until
  the gateway accepts on `127.0.0.1:17680` in the egress netns; creates the sandbox through the
  gateway with an inert command; and reads both containers
  back (`chutes_sandbox.openshell.readback`): the workload with no capability, non-root, `network`
  none in its own netns, the workload seccomp filter, masks and the runtime policy's limits; the
  supervisor with no capability in the egress netns, from the pinned image. The runtime's
  qualification (`capability-probe`) runs in a probe container with the workload's posture (its own
  netns's unprivileged ports from 0, as the driver gives the workload, and a `/tmp`: the runtime
  image is `FROM scratch`). The Podman service's graph root holds `tmp`, the `TMPDIR` of sandboxd's
  podman on that store (the grade handoff), made before the service starts. The session is v5
  and names all of it, with the key-release key the client seals provider credentials to. A
  provider credential's `env_vars` may use only names of the form `<WORD>(_<WORD>)*_<SUFFIX>` (each
  word an uppercase letter, then uppercase letters or digits; the suffix one of `API_KEY`, `KEY`,
  `TOKEN`, `SECRET`, `PASSWORD`, `ACCESS_KEY`, `SECRET_KEY`, `ACCESS_TOKEN`, `AUTH_TOKEN`, `KEY_ID`,
  `ACCESS_KEY_ID` or `PAT`), never one starting `LD_`, `GCONV`, `GLIBC_`, `MALLOC_`, `OPENSHELL_`,
  `SSL_`, `XDG_`, `PYTHON`, `NODE_` or `RUST`, ending `_PROXY` or equal to `PATH`, `HOME`, `LANG`
  or `NO_COLOR`; a create or start naming any other is refused `openshell_policy_invalid` with
  reason `credential_env_name_not_allowed`.
- **sandboxd** (`chutes_sandboxd.variant`): `openshell_ready` right after `begin`; execs through
  the gateway (`via: "openshell"`, an exec `user` refused; the CLI's stdin closed at once, so the
  command reads EOF as a standard exec does); files through sandboxd's own copier, with nothing
  paused: at `begin` sandboxd holds the workload container's main process (a pidfd), its root
  directory and `/.openshell`, and each file operation resolves its path from that root one
  component at a time, in a helper in the sandbox's `helpers` cgroup with only the capabilities a
  root copy needs (no `CAP_SYS_RESOURCE`) and no new privileges. Links resolve inside the sandbox,
  as the workload sees them (a link into `/sandbox` reaches `/sandbox`; an absolute link starts at
  the sandbox's root; `..` stops there); `..` in the request's path itself is resolved on the path's
  text before any lookup (`/a/link/..` names `/a`). `/.openshell` is refused by its path and through
  any link or name the workload gives it (`reserved_path`), left out of every `GET /tar` tree, and
  refused as a `PUT /tar` member. A `PUT /tar` member whose path passes through an existing link is
  refused (`link_in_path`); archive links are made, never followed. A path through more than 40
  links is refused (`link_loop`), and so is a path on another file system such as `/proc` or `/sys`
  (`not_workload_files`; in a `GET /tar` tree such a mount is an empty directory). Each is 400
  `invalid_request` with `details.reason`, whether the request is refused as it arrives or while it
  copies. Puts are owned by the workload's user and group, and a file appears only once it is whole:
  a put that fails or is stopped leaves no partial file (a put that replaces a file and is stopped
  between its last two steps leaves the whole new file under a `.chutes-put-` name; a `PUT /tar`
  keeps the members written before a failure). `GET /tar` lists in-container owners, a tree of
  more than 65,536 entries (sockets included) is refused rather than sent incomplete, and a read
  stops at 120 s (each 413 `payload_too_large`, the message naming the bound). Once the workload
  container has stopped, file operations answer 503 `transcript_unavailable`. File operations run
  alongside execs and each other; the grade handoff waits for those running, and later ones act on
  the grader. Background processes are not offered through OpenShell. `POST /openshell/policy`
  (`{policy, if_revision, note}` with sandboxd's `request_id` and `caller_kind`, any other key
  refused; revisions inside the fence, recorded once the supervisor reports them loaded),
  `PUT /openshell/credentials?request_id=&caller_kind=`
  (the envelope's canonical bytes; its cleartext header checked before any record in
  a fixed order, then each envelope opened once, in a helper process, which refuses a name outside
  the credential names above and installs the values through an OpenShell CLI it starts in the
  egress netns as the unprivileged user `chutes-osh-cli` (uid and gid 850), with no new privileges,
  its fixed environment and the release's names only, as every CLI call of the variant runs;
  `completed` only
  once OpenShell reports each installed provider in effect for the workload's new processes,
  `sandbox provider status --wait`: READY, the workload boundary's launch environment installed,
  asked again if a concurrent revision or release supersedes it, for at most 40 s so the answer
  fits the sandbox API's 60 s forward, else 503 `openshell_unavailable`; that answer is final for
  its envelope, whose providers stay installed and attached: a resend gets the same 503, and the
  next release for them is a `replace` envelope), `GET /openshell`;
  the supervisor's stderr and the gateway's OCSF file captured outside both containers into
  `openshell_decision` records (labelled by the shared `decision_enforcement`: the named rule's
  endpoints, else the weakest) and `openshell_log_gap` records (1,000 at most, denials kept past
  900; a decision on a line past its capture file's 32 MiB export cap is counted in the summary,
  never recorded, after one `capped` gap; OTLP bodies past the sink's cap are one `capped` gap),
  and `openshell_decision_summary` at the close; one policy revision in flight from its accept to
  its recorded outcome (`if_revision` checked again in the accept's locked section); for a hosted
  agent, the grade handoff inside the advance to grading (the pair, the gateway and the service
  stopped, then the service's store read directly, its podman naming the service's two
  additional image stores on its command line; a fresh root grader in sandboxd's own store, its
  read-back held to the standard posture; at most one handoff per sandbox; a failure's cause in
  sandboxd's journal). `GET /outputs/<sha256>`
  also serves the variant's TD-held export blobs (the gateway TOML, `containers.conf`,
  `storage.conf`, the hook's files and their list, the posture read-back projections and the
  grader's, a hosted agent's relay CA bundle, the OCSF and OTLP capture files), never the
  gateway's database, its TLS material, the CLI's client files or an envelope.
- **The model relay route** (a hosted agent sandbox): its plan is
  `chutes.sandbox-egress-plan.v2`, which the start accepts only for a variant agent and the egress
  service only when sandboxd's `init` says so (`allow_v2`). In the agent phase the resolver binds
  the relay name before the platform check, and the broker sends a TLS connection whose SNI is the
  relay name, on the relay's port, to exactly the relay's VPC address, with no DoT and no
  public-address check; its `egress_accept` names that address and, as `rule_index`, the place
  after the agent phase's rules. Every other use of the name is refused as before.
- **A variant run's runner** (a runner payload with `sandbox_variant: "openshell"`, TDX only):
  its own runner container and posture, unchanged; its session is v5 with role `runner`,
  `sandbox_variant: "openshell"` and `openshell: null`, its chain record v5, and its SL-19 intake
  takes the session's runner kinds (`runner_kind_stages`: the model relay's `relay_call`). Before
  its session is signed the agent makes a P-256 relay root in TD memory (a CA with path length 0,
  keyCertSign only, name-constrained to the relay name, valid within the session), which the
  session names (`keys.relay_root_cert_pem`, `relay_root_spki_sha256`); the root key signs one
  relay leaf and is dropped, and the leaf's key and the chain (the leaf, then the root) reach the
  runner over SL-19 only. The boot key signs no relay certificate.
- **The name service.** The member image has no OS Login or other network name-service source:
  an OS Login NSS module would send the Podman service's account lookups to the metadata server
  (`chutes_sandbox.openshell.nss`). The build and every variant start refuse one, and the
  supervisor image's name service is files only. glibc's own hesiod module (`libnss_hesiod.so.2`,
  part of libc6 on every Ubuntu image) is not refused: it is inert unless `nsswitch.conf` names
  `hesiod`, which the check refuses in every database line (it answers through DNS); `initgroups`
  is held to files and systemd like the account databases, and the stock `netgroup: nis` passes
  (the NIS module itself is refused).
- **The supervisor's NAT64 query.** At each start OpenShell v0.1.10's supervisor asks its
  resolver, the sandbox's TD resolver, for `ipv4only.arpa` AAAA once (RFC 7050 NAT64 discovery).
  The name is outside every plan, so the resolver refuses it and the fence records that one DNS
  refusal; the supervisor goes on with no discovered prefix. Its policy DNS answers no AAAA
  (`auto`, and the egress netns has no IPv6 default route).
- **Differences from the standard posture.** The containers' cgroup parent is Podman's, not
  `/chutes-sandboxes/<id>` (the variant runs isolated sandboxes only). The Podman service has no
  mount namespace of its own (its containers' mounts must be visible to sandboxd), so the TEE
  device sysfs directories are masked inside both containers by the hook instead. The TD-local
  gateway drives the per-sandbox rootful Podman API, which is root-equivalent in the TD, so it is
  in the variant TD's trusted base as sandboxd is: the records and the fence depend on it. It is
  reachable only from sandboxd and the supervisor's authenticated session over the egress netns's
  loopback, and the read-back refuses a container whose posture or mounts differ from the
  placement's (no Podman socket or gateway state reaches either container).

## The scratch disk

A shared member is created with one GCE data disk, `<member>-scratch`, device name `chutes-scratch`,
`pd-balanced` over NVMe and deleted with its instance (`autoDelete`): 100 GB on TDX `c3-standard-8`,
360 GB on SEV-SNP `n2d-standard-32`. On TDX the attached disk is what gives the shape its `pd1`
RTMR0, which the pins carry; its content is never measured. Isolated shapes have no data disk.
Their scratch is the image's own `chutes-scratch` GPT partition on the boot disk. What follows
applies to that partition too. In `tmpfs` storage mode the image and its writable state are kept
in TD memory.

- **Which device.** `chutes-scratch.service` runs `chutes-scratch-setup` from the dm-verity role.
  It takes `/dev/disk/by-id/google-chutes-scratch`, else the in-image partition. Only the sandbox
  class makes that link: `65-chutes-gce-disk-naming.rules` and `chutes_gce_nvme_name` read the
  device name GCE puts in the NVMe Identify data. The host chooses that name, so it is not trusted.
  A host that gives the name to another disk gains nothing. The disk is formatted with a new key
  like any other, and a claim checks its size and inodes against the shape (`scratch_min_bytes`)
  and that `/var/lib/containers` is `/dev/mapper/chutes-scratch`.
- **Two layers, both per boot.** The sandbox class's drop-in of the unit
  (`roles/sandbox-node/files/50-sandbox-scratch-memory-tags.conf`) sets `CHUTES_SCRATCH_TAGS=memory`,
  so the script runs `chutes_guest_common.ephemeral_volume --in-memory-tags`
  (`prepare_memory_tagged_volume`), which formats the whole device on every boot:
  - **Integrity, below:** a dm-integrity device, `chutes-scratch-tags`, over the disk with one
    SHA-256 tag per 4 KiB block and no journal. The tag is an unkeyed hash over the block's sector
    number and its content, not a MAC: what protects it is where it is kept. Its metadata (the
    tags) is not on the disk: it is a memfd in guest memory, sealed against resizing, behind a loop
    device with autoclear. The host never holds a tag.
  - **Encryption, above:** LUKS2 `aes-xts-plain64` on `chutes-scratch-tags`, without LUKS
    integrity, with a 64-byte key from `os.urandom` held only in guest memory, passed to
    cryptsetup on stdin and zeroed afterwards, and a detached LUKS2 header kept in a memfd, never
    on any disk.

  Before `mkfs.ext4` runs, the tag store's loop device (its memfd backing, autoclear, size,
  read-write), the tags table (the disk at offset 0, all of it, direct mode, the loop device as its
  metadata device, `internal_hash:sha256` with no key, and no discard or recalculation option,
  either of which would let a block be read without its tag), the LUKS2 header and the crypt
  mapping (on `chutes-scratch-tags`) are asserted. A fresh filesystem is made on every boot
  (`lazy_itable_init=0`) and mounted at `/var/lib/containers` with
  `nosuid,nodev,prjquota,errors=remount-ro`. If any step fails, the unit fails. The agent then
  does not start (`Requires=` and `AssertPathIsMountPoint=/var/lib/containers`), and nothing falls
  back to RAM.
- **Freshness within the boot.** Every block the disk returns is hashed with its block number and
  compared with the tag the TD stored in its own memory when it last wrote that block. A block the
  host replays (an earlier valid content of that block), moves (another block's content) or never
  had written reads as an error (`EILSEQ`/`EIO`), never as data. Task images, checked by digest
  when they are pulled, and what the containers write therefore read back from the scratch as the
  TD wrote them, or not at all. Forging a block means finding a second preimage of SHA-256, and the
  tags are out of the host's reach for as long as TD memory is (chutes-vm-images'
  `tests/host/test_ephemeral_volume_memory_tags_real.py` runs the replay, the move and the
  unwritten block against the real binaries).
- **Nothing persists across boots.** The disk outlives a GCE reset until its instance is deleted.
  What an earlier boot wrote is ciphertext under a key and header that existed only in that boot's
  memory, and its tags went with that boot's memory. The next boot formats the device again with a
  new key and an empty tag store, so it can neither read the old content nor accept it; mkfs and
  the pre-writes overwrite what the filesystem reads.
- **Guest memory.** 32 bytes for each 4 KiB block written since the boot, at most 1/128 of the
  device, plus 1 MiB of dm-integrity superblock and journal area. That is at most 800 MiB on TDX
  `c3-standard-8` (100 GB), 2,880 MiB on SEV-SNP `n2d-standard-32` (360 GB) and 248 MiB on the
  isolated shapes (the 31,744 MiB partition). It is kernel memory outside every slot's cgroup,
  so it comes out of the shape's reserved memory (4 GiB plus 496 MiB per slot, "Reserves" above).
- **What is on it.** Workload data only:
  - each slot's podman store (`/var/lib/containers/sbx/<id>`, under the slot's project quota);
  - the member image store (`/var/lib/containers/member-images`, project 999);
  - pull staging;
  - Podman's image-copy directory (`/var/lib/containers/tmp`).
- **What is not on it.** Anything measured, and any key or control state. That covers the
  dm-verity root on the boot disk, the kernel and initrd, the measured configuration, the boot key
  and certificates, the ledger key, sessions, signed chains and records, and sandboxd, memberd and
  egress state. All of it is on the verity root, under `/run` or in the tmpfs overlay, so in guest
  memory. Nothing measured is read from the scratch, and no key, record or control decision is.
- **Availability.** The host can still make reads fail or withhold writes, and a reboot loses
  everything. The TD never reads a block it did not write last, but a failed read is neither
  confined to one slot nor always seen as a failure:
  - **A metadata error** (a block of an inode table, a directory, an extent tree, a bitmap or
    ext4's journal) makes ext4 remount the member's one scratch filesystem read-only
    (`errors=remount-ro`). Every slot on a shared member uses that filesystem, so every slot's work
    fails, not only the slot whose block it was.
  - **A data error** (a block of a file's content) fails only the reads of that block, as `EIO` in
    the processes that make them; ext4 does not remount. The slot's work normally fails with it (a
    block of a member image layer fails in every slot that reads it). A program that takes the
    error for a missing or empty file, as code that catches `OSError` broadly does, goes on with a
    different result instead, so a host that fails reads selectively can change a slot's result,
    not only stop its work.
  - **No record notes it.** No slot record, transcript or export notes an integrity error; it shows
    only as the failures above.

## Security properties

| Property | What the class makes true inside the TD |
|---|---|
| Measured image | The TD runs the measured sandbox image; sandbox-api checks its quote against the exact pin in the published pin set, with the GCP TDX TD-identity rule (MRCONFIGID and MROWNERCONFIG zero; MROWNER non-zero and equal to the value bound at the machine's first verified enrollment) |
| Bound session | The session is built from enforced state, signed by the boot key and bound into the quote's `report_data`; sandboxd serves TLS only with a leaf chained to the boot certificate. The boot key is held by the agent, the attestation service and its 8443 front; sandboxd's unit cannot open it or configfs-tsm |
| Recorded operations | Every operation is recorded before it takes effect, in a signed hash chain closed by a signed close |
| No maintenance access | No provisioning, WireGuard or sshd; single use; every operation, from any caller, is accepted and recorded before effect. The TD records the `caller_kind` the API asserts and refuses one that conflicts with the sandbox's owner kind; it cannot authenticate the person behind the API |
| Enforced egress | Egress rules are enforced by the measured egress service and nftables in the TD; the plan digest is in the signed session; every allowed connection is recorded before any byte goes to the destination, and refused names are counted |
| Complete transcripts | The TD marks the candidate start, never drops an accepted operation's outcome, and marks a transcript complete only after a valid close. In patch-transfer grading only the candidate's patch crosses into a clean grader TD: the candidate's processes, files outside the diff and session state cannot affect grading. The patch runs under the benchmark's own evaluation, so its verdict is that evaluation's verdict, weak tests included |

## Limits

- **The scratch's availability.** The host can make the scratch's reads fail or lose its writes
  ("Availability" under "The scratch disk").
- **Image reads.** A pulled image is checked by digest at the pull and not re-hashed when its
  files are read. On the scratch those reads return the bytes the TD wrote after the digest check,
  or fail.
- **Shared-mode grading** runs in the agent's sandbox ("graded in the agent's sandbox"), without
  the clean grader TD of patch-transfer grading.
- **Device hiding.** `InaccessiblePaths` hides the boot key, configfs-tsm, the TEE guest devices
  (`/dev/sev-guest`, `/dev/tdx_guest`, `/dev/tpm0`, `/dev/tpmrm0`), the TDX RTMR sysfs directory
  and each TPM's sysfs device directory (`/sys/class/tpm/tpm0`, `/sys/class/tpmrm/tpmrm0`: the
  vTPM's PCRs, which an SEV-SNP workload could otherwise read) from sandboxd's mount namespace.
  sandboxd starts the workload containers, so their `/sys` shows the sysfs directories hidden too.
  sandboxd keeps the capabilities podman needs, so code running as root inside sandboxd could undo
  the hide. The workload's barrier to those devices is the container's device policy: no
  `--device`, `--device-cgroup-rule`, `--gpus` or `--privileged`, and `HostConfig.Devices` read
  back empty.
- **Domain fronting.** The broker checks only a connection's first TLS SNI or HTTP/1.x `Host`
  (and refuses a `CONNECT` or absolute-form request target naming another host). Later
  requests on a kept-alive connection and the `Host` inside TLS are not inspected, so an
  allowed name served by a CDN that routes on `Host` can reach that CDN's other tenants. The
  allowlist bounds the names a sandbox may open connections to, not every party those
  front ends serve.

## Differences from ordinary images

- `deploy_chute`, `stop_instance`, `seal_egress` and `collect_runtime_evidence` are refused with
  `sandbox_class`; on an isolated shape only `start_sandbox` is served, once (`claim_member`,
  `release_slot` and `release_member` answer `class_refused`); a shared shape takes the member's
  four commands.
- An agent restart after a start powers the TD off (sandboxd first signs `close monitor_lost`).
- The class's command hook sits at the call site in chutes-vm-images' `chutes_agent/service.py`
  (`AgentConfig.sandbox_node`, default off), not in `runner.py`; an ordinary image never imports
  the sandbox packages.
- There is no model gateway and no model key in any TD.

## Differences from Docker

For harness integrators:

- The workload seccomp profile of ordinary chute containers applies. It denies `mount`,
  `umount`/`umount2`, `pivot_root`, `chroot`, `add_key`/`keyctl`/`request_key`, `bpf`, the kexec
  and module calls, `process_vm_readv`/`process_vm_writev`, `ptrace`, `io_uring_*`,
  `userfaultfd`, `perf_event_open` and `socketcall`, so gdb, strace, chroot and io_uring fail.
  Only the socket families `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` exist.
- Capabilities are `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `NET_BIND_SERVICE`,
  `SETFCAP`, `SETGID`, `SETPCAP` and `SETUID`: there is no `SYS_CHROOT`, `SYS_PTRACE` or
  `NET_RAW`, and `no-new-privileges` stops setuid elevation (sudo). Unlike Docker, a non-root
  `process.user` also holds these ten as ambient capabilities (podman 5.7).
- The image's ENTRYPOINT and CMD never run: the container runs an idle `sleep infinity`, and a
  process started with `log_path` needs `sh`. `VOLUME` and `HEALTHCHECK` are ignored.
- PID 1 of a sandbox behaves as Harbor's: its Docker environment runs `sh -c "sleep infinity"`,
  whose shell (dash on Debian and Ubuntu images) stays PID 1 with the `sleep` as its child. Here the
  shell is the TD's own static busybox, bound read-only at `/.chutes-init/sh` and run as
  `sh -c 'sleep infinity; exit $?'` (its `sleep` is busybox's, so the image needs none). It reaps
  every process re-parented to it, so a daemon's double fork (`qemu -daemonize`, `--daemon`) leaves
  no zombie for `pgrep` or `ps` to count. TERM, HUP, INT, USR1 and QUIT sent to PID 1 from inside
  the container are ignored, as under Harbor. Killing the `sleep` (or `kill -9 -1`) ends the
  container with the `sleep`'s status (130 for INT, 143 for TERM, 137 for KILL), which closes the
  sandbox `container_exited`, as Harbor's container ends then; the kernel drops any other signal
  sent to PID 1 from inside too. A gVisor sandbox runs the same init, whose shell traps
  every signal whose default action would end or stop it (`trap : HUP INT QUIT ... SYS 34 ... 64`):
  gVisor does not shield a container's PID 1 from a signal it does not handle, as Linux does. Its
  `sleep` keeps each default action, so the same statuses end the container. Four signals differ
  under gVisor, sent to PID 1 from inside: `kill -KILL 1` (no handler takes it) and signals 32 and 33
  (glibc keeps them, so the shell cannot handle them) end a gVisor sandbox, and `kill -STOP 1` (no
  handler takes it either) stops PID 1, so orphans are not reaped until a CONT; under runc all four
  are dropped.
- Core dumps: the container starts with `RLIMIT_CORE` soft 0 and hard unlimited
  (`--ulimit=core=0:-1`, read back from `HostConfig.Ulimits`), so a process may raise its own limit
  (`ulimit -c unlimited` succeeds). No core file is ever written, at any limit: the TD's
  `kernel.core_pattern` is `|/bin/false`, which reads none of the dump, `fs.suid_dumpable` is 0 and
  systemd-coredump stores nothing (`roles/security/tasks/no-egress.yml`). So crash analysis from a
  core file is not possible, as gdb on a live process is not (`ptrace` is denied). The agent
  refuses to create a container (`readback_mismatch`, before any effect) unless
  `kernel.core_pattern` reads exactly `|/bin/false` and `fs.suid_dumpable` reads 0, as it refuses
  one while user namespaces are allowed.
- Open files: every workload process starts with `RLIMIT_NOFILE` 1048576 (soft and hard), above
  Docker's default (1024 soft, 524288 hard under Docker 29.1.3), so a server that opens many files
  (mongod, say) is not held at 1024. sandboxd sets no `nofile` itself: podman 5.7.0 writes
  1048576 into the container's spec, which runc gives the init and runsc every process of a gVisor
  sandbox, and a runc `podman exec` takes the limit of sandboxd's podman: `LimitNOFILE=1048576` in
  `chutes-sandboxd@.service` and `chutes-sandboxd-warm@.service` (held by chutes-vm-images'
  `tests/unit/sandbox/test_gvisor_role.py`), so a change of that unit line changes every runc
  exec's limit.
- Memory: a shared slot's class memory is its `memory.max`, its only memory bound (no swap, no
  throttle below it), so a memory overrun is OOM-killed at once, as under Docker. As with Docker
  (dockerd and containerd-shim below 0, containers at 0), the slot's control processes (sandboxd's
  podman processes and `conmon`) and a runc container's idle init are at `oom_score_adj` -1000 and
  the workload's processes at 0, so an OOM kill takes a workload process and a runc sandbox keeps
  running; a gVisor sandbox ends with its Sentry and is reported failed. Unlike Docker, a shared
  member's dirty page limits are small (`vm.dirty_bytes` 64 MiB), so a heavy writer is paced at the
  disk's speed rather than buffered in memory.
- Host device paths are masked: `/sys/{bus/pci,block,class/block,dev,bus/virtio,class/rtc,
  devices/pnp0,bus/pnp,bus/acpi,firmware}` and `/proc/{bus/pci,partitions,driver/rtc}`.
- The network: IPv6 on the loopback only, as in a Docker container whose network has no IPv6:
  `lo` carries `::1`, `/etc/hosts` names it (`::1 localhost ip6-localhost
  ip6-loopback`), and a server on `[::1]` is reached there under runc and gVisor alike; any other
  IPv6 address is unreachable (`ENETUNREACH`: no IPv6 route leaves `lo`). `127.0.0.0/8` and `::1`
  stay inside the container except the reserved `127.0.0.53:53` (the TD resolver) and
  `127.0.0.1:15001` (the broker); any DNS (UDP or TCP 53, any address) goes to the TD resolver;
  other UDP is rejected; ICMP is dropped; the hostname is `sandbox`; unprivileged processes may
  bind low ports.
- Egress is allowlist-only, per phase. A `*` rule (Harbor's `public`, verifiers' `["*"]`) still
  goes through every check and never reaches a platform endpoint.
- Broker protocols: TCP egress needs a TLS ClientHello with SNI or an HTTP/1.x request with
  `Host`, equal to the name the container resolved. SSH (including `git@…`), `git://`, database
  and SMTP protocols, h2c with prior knowledge and ECH-only clients are refused; a
  server-speaks-first protocol waits out the 10 s peek and is refused `authority_required`.
  Only the first SNI or `Host` of a connection is checked (a `CONNECT` or absolute-form target
  must name the same host); later requests on the connection are not, so an allowed CDN name
  can front other tenants of that CDN ("Domain fronting" under "Limits").
- Synthetic DNS: an allowed name always gets a synthetic `198.18.0.0/15` answer, so a name that
  does not exist upstream fails at connect rather than with NXDOMAIN; AAAA and other query
  types for allowed names come back empty. A sandbox process can shadow its own UDP resolver
  binding; that breaks only its own lookups, because the broker still admits only names the TD
  resolver bound, with a matching SNI or Host.
- Output caps: 16 MiB inline and 64 MiB stored per exec stream; past the stored cap, or the
  timeout, the exec's process tree is killed. As with `docker exec`, a process that double-forks out
  of that tree (reparented to the container's PID 1) survives the kill; it stays inside the
  single-use sandbox and ends with it. A tree kill stops the tree first (the root, then round by
  round every process descending from it, each held by a pidfd) and only then kills it, so a process
  forking at that moment cannot leave a child out of the kill. A cancel (`DELETE
  /processes/{exec_id}`) kills the same tree and reports `cancelled`; under runc the exec's root is
  the process runc's own pid file names for that exec (below), never one of runc's setup
  stages (`runc:[0:PARENT]` and the like, which exit within milliseconds), and a cancel that reached
  no process of the exec reports `outcome_unknown` rather than `cancelled`. **runc exec identity.**
  `/etc/chutes-sandbox/containers.conf` registers the runtime `runc` as the
  exec-identity wrapper `/usr/local/libexec/chutes-sandbox/runc-exec` (a bash script of the
  sandbox-node role, in the measured root like runc itself), which runs `/usr/bin/runc`. Every runc
  `podman exec` sandboxd starts (an exec, a background process, a log copier) carries a token of its
  own (`podman --runtime-flag=chutes-exec=<token>`, 128 random bits); the wrapper writes it to
  `exec_pid.token` beside conmon's pid file in the exec session's directory before it runs runc, and
  runc writes the exec's process id to `exec_pid`. sandboxd takes the exec's root from the session
  whose record names its token (and only while that pid is a process of the container started from
  outside it), so no exec's root is inferred from the process tree and no exec can take another's.
  An exec not seen in its 2 s window is looked for by its token when it is killed, and once its
  podman helper was killed (a cancel, the timeout or the output cap) again until it is found or no
  process of the slot's own cgroup leaves still names its token (its conmon has ended or never
  started), at most 10 s: two execs unseen at once (neither attributed, so a cancel would leave
  processes running until the close) cannot occur. A runtime call still pending when those 10 s end
  is ended: the processes of the slot's leaves that name its token (its conmon, the
  wrapper, a podman child) and every process of the slot descending from them (runc, its setup
  stages, anything runc started) are stopped, then killed, so nothing of it runs on until the close.
  The exec counts as killed (a cancel's `cancelled`) only when runc's pid file, read while they were
  stopped, named one of them as the exec's own process; otherwise a cancel stays `outcome_unknown`.
  A runc exec that carries no token passes through the wrapper unchanged; a malformed or repeated
  token, a token call whose runc subcommand the wrapper cannot identify, an exec without conmon's
  `exec_pid`, or that pid file on another subcommand refuses the call; runc without the wrapper
  refuses the flag, so no sandboxd exec runs unbound. sandboxd reads records only in podman's
  container and exec session directories (64 hex digits, on the store's own file system), each
  without blocking or following a link and only as a small regular file, so nothing the workload
  makes in its `/dev/shm` (podman's `userdata/shm`), a FIFO included, is read or can stall it. No
  signed field names the wrapper: runc has no measured runtime file (a runc session v4 has no
  `oci_runtime` block, a runc member v2's has `config_sha256: null`, and the provenance's
  `sandbox_oci_runtimes` lists gVisor only), and the wrapper is image content covered by the
  measured root, as runc, `containers.conf` and sandboxd are. File and tar reads and request bodies
  are capped at 64 MiB, and the stored transcript and output per sandbox is bounded (1 GiB with a
  terminal reserve). An empty directory's `GET /tar` archive can be put back with `PUT /tar` into an
  existing directory, which takes the archived directory's mode. `GET /tar` lists each member's
  owner as the sandbox sees it. `PUT /tar` gives every member the sandbox's own owner (root, or the
  OpenShell variant's workload user), whatever owner the archive names.
- No user namespaces inside the container: the sandbox class sets
  `kernel.unprivileged_userns_clone = 0` (a sandbox-only sysctl drop-in,
  `/etc/sysctl.d/60-chutes-sandbox-userns.conf`), so `unshare -U` (and `unshare -Urn`) fails for uid
  0 and for any other user. This matches Docker: Docker's default seccomp profile allows `unshare`
  and namespace-creating `clone` only with `CAP_SYS_ADMIN`, which a default container lacks. The
  workload profile is derived from podman's `/usr/share/containers/seccomp.json`, which without the
  sysctl allows a capable nested user namespace for uid 0 and uid 1000; podman, running as root,
  still creates the container's own `--uidmap` namespace. The agent refuses a start while the key
  reads anything but 0 (`readback_mismatch`).
