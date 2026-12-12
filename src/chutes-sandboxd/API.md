# sandboxd API (SL-08)

sandboxd is the measured per-sandbox service in a sandbox-class TD. Its only caller is
sandbox-api. It records every operation, reads included, with an accept record before any
effect and exactly one outcome, in one signed hash chain (SL-09,
`chutes_sandbox_common/sandbox_session.py`). This file is the contract of record for SL-08;
[docs/contract-labels.md](../../docs/contract-labels.md) defines the SL labels.

The session is `chutes.sandbox-session.v4` and every record `chutes.sandbox-record.v4`
(v3's fields plus the boundary), in every role
and on both classes of shape: sandboxd refuses to start on a v1, v2 or v3 session. Seq 0, `open`,
carries the start self-check and the boundary, `{boundary, isolation: {boot_key, configfs,
devices: {/dev/sev-guest, /dev/tdx_guest, /dev/tpm0, /dev/tpmrm0}, tdx_measurements}, state:
"bootstrap"}`, every isolation value `absent` or `hidden`; a TD whose self-check fails never
reaches `open`. `boundary` is `{"mode": "isolated"}` on an isolated shape and `{"mode":
"shared_vm", "ledger_head": {seq, sha256}}` in a shared slot (below). Each TPM entry covers the node and its sysfs class entry (`/sys/class/tpm/tpm0`,
`/sys/class/tpmrm/tpmrm0`, whose `pcr-*` files read the PCRs) together: `absent` when neither
exists, `hidden` when each one present is hidden. That meaning belongs to the image, not the
record: an image built before the sysfs mask signed the same `hidden` while the
sysfs entry was readable, so a verifier reads the TPM entries under the pinned release identity
(the measurement) and never from the record alone. Any other TPM (a node `/dev/tpm<N>` or
`/dev/tpmrm<N>`, or an entry of `/sys/class/tpm` or `/sys/class/tpmrm`, other than tpm0 and
tpmrm0) is neither masked nor named in the record, so it fails the self-check. The
`/dev/sev-guest` entry covers the node and the SEV-SNP guest device's sysfs class entry
(`/sys/class/misc/sev-guest`, the twin of TDX's `tdx_guest` directory) together, by the same rule
(an image built before that mask signed `hidden` while the directory could be listed). Record
ends (`mono_end_ns`) never decrease.

## Transport

- `https://<member internal IP>:8002`, TLS 1.3 only; a shared slot's sandboxd listens on its slot's
  port instead, `8100 + index` (below).
- The server certificate is S, a P-256 leaf signed by the TD's boot key (the certificate the
  member serves on `:8443`), `serverAuth`, not a CA, valid inside the boot certificate's
  validity, carrying canonical `{sandbox_id, start_request_sha256, issuer_spki_sha256}` under
  `SANDBOX_SERVING_LEAF_OID`. The caller completes the handshake presenting its client
  certificate, then checks S with `verify_serving_leaf` **before writing any request byte**.
- A client certificate is required: the baked, public sandbox-api certificate
  `/etc/chutes-sandbox/sandbox-api-client.crt` (self-signed, `clientAuth`). Its SPKI sha256
  must also equal the start payload's `client_spki_sha256`. Any other certificate, or none,
  fails the handshake. This is TLS with a pinned client certificate; rotating it means an image
  rebuild.

## Requests

Every operation request carries `request_id` and `caller_kind`.

**`caller_kind`** is one of `password`, `runner`, `service`. It must be the session's owner kind
(`password` for a console sandbox, `runner` for a run-owned one), or `service`, which is
accepted only for `POST /begin`, `POST /close` and `POST /egress/advance` with `to: "closed"`.
Anything else is 400 `invalid_request` with no record.

**`request_id`** grammar and endpoint binding:

```
key:[0-9a-f]{64} | exec:[A-Za-z0-9_-]{1,64} | begin:<this sandbox_id> | close:<this sandbox_id> | op:<lowercase uuid4>
```

| Endpoint | Accepted ids |
|---|---|
| `POST /begin` | `begin:<sandbox_id>` |
| `POST /close` | `close:<sandbox_id>` |
| `POST /exec` | `exec:<exec_id>`, equal to the body's `exec_id` |
| every other operation | `key:<64 hex>` or `op:<uuid4>` |

`self:<sandbox_id>` is TD-only (self-closes); a client-sent `self:` id is 400. sandboxd treats
`key:` ids as opaque (the API derives them from its full idempotency scope). The same id with the
same body returns the stored result; with a different body, or on another operation, 409
`request_id_reused` (409 `exec_id_reused` on `POST /exec`). Bodies are compared as canonical JSON (raw bytes for
`PUT /files` and `PUT /tar`, with their query parameters).

**Recorded operations:** `begin`, `exec`, `process_start`, `process_stop`, `file_put`,
`file_get`, `stat`, `tar_put`, `tar_get`, `egress_advance`, `close`; and sandboxd's own event
`process_exit` (below). Evidence reads (`GET /session`, `/state`, `/records`,
`/outputs/{sha256}`, `/egress`, exec polls and `GET /processes/{process_id}`) are not operations
and write nothing.

## Endpoints

| Endpoint | State | Request | Response |
|---|---|---|---|
| `GET /session` | any | | `{session, signature, issuer_cert_pem, serving_cert_pem}` |
| `GET /state` | any | | `{state, phase, revision, candidate_started, head: {seq, sha256}}` |
| `POST /begin` | bootstrap, once | `{request_id, caller_kind, if_session_sha256}` | `{phase, revision, candidate_started, records: {accept_seq, outcome_seq}}` |
| `POST /exec` | running | `{request_id, caller_kind, exec_id, argv, cwd?, env?, user?, timeout_seconds, wait_seconds?}` | 200 terminal or 202 running (below) |
| `GET /exec/{exec_id}` | any | `?wait_seconds≤30` | as `POST /exec` |
| `POST /processes` | running | `{request_id, caller_kind, argv, cwd?, env?, user?, log_path?}` | `{process_id, records}`; the process's output is captured by sandboxd (below) |
| `GET /processes/{process_id}` | any | | `{process_id, state: "running"\|"exited", exit: <process_exit data>\|null, records: {start_seq, exit_seq}}` (`exit_seq` null while running) |
| `DELETE /processes/{process_id\|exec_id}` | running | `?request_id=&caller_kind=` | `{process_id, killed, records}` |
| `PUT /files` | running | `?path=&mode=&request_id=&caller_kind=`, raw body ≤ 64 MiB | `{path, size, sha256, records}` |
| `GET /files` | running | `?path=&request_id=&caller_kind=` | raw bytes ≤ 64 MiB; headers `X-Sandbox-Record-Seq`, `X-Sandbox-Content-Sha256` |
| `GET /stat` | running | `?path=&request_id=&caller_kind=` | `{exists, is_file, is_dir, size, mode, records}` |
| `PUT /tar` | running | `?path=&request_id=&caller_kind=`, gzip or tar ≤ 64 MiB (≤ 256 MiB and 65 536 members and sparse runs expanded) | `{path, archive: {sha256, bytes}, member_manifest_sha256, members, records}` |
| `GET /tar` | running | `?path=&exclude=&request_id=&caller_kind=` | gzip tar rooted at `.`, ≤ 64 MiB; headers as `GET /files` |
| `POST /egress/advance` | running | `{request_id, caller_kind, to, if_revision}` | `{phase, revision, candidate_started, cut_connections, records}` |
| `GET /egress` | any | | `{plan_sha256, phase, revision, candidate_started, fenced}` |
| `GET /records` | any | `?from_seq=&limit≤1000` | `{records: [{record, signature}], head}` |
| `GET /outputs/{sha256}` | any | | raw bytes of a stored exec or process stream or `file_get`/`tar_get` body |
| `POST /close` | bootstrap, running | `{request_id, caller_kind, reason}` | `{close_seq, head_sha256}` |

`records` in a response is `{accept_seq, outcome_seq}`.

### Exec

- `argv` is passed unchanged to `podman exec`; sandboxd adds no shell (Harbor commands arrive as
  `["bash", "-c", cmd]`).
- Each stream is stored up to 64 MiB. Past that the exec is killed and the outcome has
  `output_limit_exceeded: true`. On `timeout_seconds` the exec is killed and the status is
  `timed_out`.
- **202** `{exec_id, state: "running", records: {accept_seq}}` is returned when the exec is
  still running after `wait_seconds` (default 25, at most 30).
- **200** `{exec_id, state: "completed", status, exit_code, signal, timed_out,
  output_limit_exceeded, stdout_b64, stderr_b64, stdout: {sha256, bytes, total_bytes,
  truncated}, stderr: {...}, duration_ms, records: {accept_seq, outcome_seq}}`.
  `stdout_b64` / `stderr_b64` are base64 of the first 16 MiB of the raw stored bytes; when a
  stream's `bytes` exceeds 16 MiB the complete stored bytes come from `GET /outputs/{sha256}`.
  The record digests cover the raw stored bytes.
- The accept records the request **as sent**: `cwd` and `user` are null when omitted;
  `env_names` / `env_sha256` cover the request's `env` (`{}` when omitted).
- `DELETE /processes/{exec_id}` cancels a running exec (SL-01): the `process_stop` accept
  (`process_id` = the exec id) comes first, then the exec's process tree is killed and the exec
  settles `status: "cancelled"` (`exit_code: null`, `signal: 9`); the stop answers once the
  exec has settled (at most 10 s), `killed: true`. A cancel that arrives while the exec's
  process is still being identified (up to 2 s after it starts) is carried out once it is. An
  exec whose process was never identified and signalled is not reported cancelled: only its
  podman helper is stopped, the exec settles `outcome_unknown`, and the stop says
  `killed: false`. An exec cancelled while it still waits to start (behind another exec's or a
  background process's start) is never started: it settles `cancelled` with `exit_code: null`
  and `signal: null`, and the stop says `killed: false`. A settled exec gives
  `killed: false`. A replay of the same request returns the stored result.
- Exec ids and background process ids are one namespace for `DELETE /processes/{id}`: a
  `POST /exec` whose `exec_id` names a background process gets 409 `exec_id_reused` (no
  record), and a new process id never equals an exec id.
- Processes are signalled through pidfds after their identity (start time, container cgroup)
  is checked, never by a bare pid.
- A host-side helper killed by a signal records `exit_code: null` and that `signal`.
- Inline streams and `GET /files` / `GET /tar` bodies are read back from the store's files by
  digest; sandboxd keeps no other copy.

### Background processes

- `POST /processes` runs `podman exec` attached (no `--detach`), `argv` unchanged, in the
  sandbox's `helpers` cgroup leaf. sandboxd reads the process's stdout and stderr outside the
  container and stores each up to 64 MiB. Past that cap (or the store's reserve line) it keeps
  reading and counting both pipes and stores nothing more; it never kills a background
  process for its output (an exec is still killed at the cap).
- `log_path` (absolute): every byte sandboxd reads, past the cap included, is also appended to
  that file inside the container by `podman exec --interactive [--user=U] sbx-<id> sh -c
  'exec cat >>"$0"' <log_path>` (the image needs `sh`; a copier that ends before the process
  starts fails the start with `invalid_request`). The copier is started, and its process
  identified, before the process; a copier still running whose process was not identified
  (within 2 s) refuses the start `outcome_unknown` before the process is spawned, so the
  copier is never taken for the process. The file is a convenience copy for the workload; the
  stored streams are the evidence. A copier that ends later stops the copy, not the capture;
  one that does not take a chunk within 1 s (a FIFO nobody reads, a stopped `cat`) is killed
  and the copy ends, so it never holds up the capture.
- The `process_start` outcome is `completed` with `process_id` once the process's helper runs:
  the process is then started. It is `outcome_unknown` when its process (or its log copier)
  could not be identified while its helper ran (the helper is killed), and `failed`
  (`invalid_request`) when no helper could start. A process that ended before it was seen,
  or that podman refused (exit 125, 126 or 127 with podman's message on stderr), is
  `completed` and exits at once. A start that settles `failed` or `outcome_unknown` has
  whatever it started killed and gets no `process_exit`. For a start refused because a
  process was not identified, sandboxd then looks once more, still holding the process-tree
  lock, and kills any container process root that appeared since its own snapshot and
  belongs to no exec or process; it kills none while an exec whose process was not identified
  still runs (that root may be the exec's). A root that appears later still is killed by the
  close's `podman kill`.
- At most 32 background processes are live at once (started without their `process_exit`,
  starts in flight included); one more `POST /processes` gets **429 `too_many_operations`**
  before any record.
- Every started process gets exactly one `process_exit` (observer `sandboxd`, stage
  `outcome`, no request), after its start outcome: `{drained, duration_ms, exit_code,
  process_id, signal, status, stderr, stdout}`, the streams `{sha256, bytes, total_bytes,
  truncated}` as an exec's (`bytes` stored, `total_bytes` read; `truncated` iff
  `total_bytes > bytes`).
  - `status: "exited"`: the process ended by itself; sandboxd read both pipes to their end
    (`drained: true`) and records its `exit_code` (a helper killed by a signal: `exit_code:
    null` and that `signal`, and the process's tree is killed too). At a stop or the close, a
    process that had already ended but whose helper was still running at the drain bound has
    its helper killed; its `exit_code` and `signal` are then both null (its status was never
    reported), never sandboxd's own kill of the helper.
  - `status: "killed"`: sandboxd killed its tree (`exit_code: null`, `signal: 9`) for a
    `DELETE /processes/{process_id}` or at the close. The pipes are then drained for at most
    2 s (0.5 s on SIGTERM); `drained: false` when that bound cut the reading, and bytes
    written after that point are counted nowhere. A helper still running at the bound is
    killed and awaited for at most 0.5 s more.
  - A `process_exit` that cannot be appended is not taken as recorded: the process stays
    `running` in its view, and the next `DELETE /processes/{process_id}` or the close appends
    that same exit.
- `DELETE /processes/{process_id}`: the `process_stop` accept, the tree killed and drained,
  the `process_exit`, then the stop outcome (`killed: true`). A process that ended by itself
  first has its `exited` record before the stop outcome, and the stop says `killed: false`.
  A stop whose `process_exit` could not be appended fails (503 `transcript_unavailable`); the
  next stop appends it and says `killed: false`.
- `GET /processes/{process_id}` (any started process, also after it exited and after the
  close; an unknown id or an exec id is 404 `process_not_found`): `state` is `exited` once its
  `process_exit` is recorded, `exit` that record's data. Stream bytes come from
  `GET /outputs/{sha256}` with the stream's digest.

### Files and tar

- `GET /files` and `GET /stat` read only the first tar header of
  `podman cp sbx-<id>:<path> -` before acting. `GET /files` returns a regular file's bytes; any
  other type is a `file_not_found` outcome (404). A missing path for `GET /stat` is a completed
  `stat` with `{exists: false, is_file: false, is_dir: false, size: null, mode: null}`. A path
  counts as missing only when the copier exited non-zero and podman's last stderr line is
  exactly `Error: "<path>" could not be found on container sbx-<id>: no such file or
  directory` (podman 5.7, `<path>` quoted as Go's `%q`); any other copier failure (an OOM
  kill, a host-side storage ENOENT, an error naming another path) and any path containing `*`
  (podman reports those not found without a lookup) is a failed outcome
  `transcript_unavailable` (503).
- `PUT /tar` accepts only archives that podman's reader, Go's `archive/tar`, and the helper
  read as the same members; anything else is 400 `invalid_request` before
  any record:
  - Headers: ustar, GNU or V7, each with a valid checksum and number fields Go's reader
    parses (octal digits, or base-256). A GNU or V7 header has an empty prefix field. No star
    header.
  - Member types: regular file (`0`, or `\0` with no extension header), directory (`5`), hard
    link (`1`), symbolic link (`2`), old GNU sparse file (`S`, in a GNU header, with at most a
    GNU long name), and devices (`3`, `4`) and FIFOs (`6`), which are then refused as such. No
    global PAX header (`g`) and no other type.
  - Each member has at most one extension header: a GNU long name (`L`) or long link name
    (`K`), non-empty, or a PAX extended header (`x`). An extension header holds at most 1 MiB
    (Go's limit, refused before it is parsed), and its padding is zeros.
  - PAX records, each at most once: `path`, `linkpath`, `uname` and `gname` (non-empty, no
    NUL); `size`, `uid` and `gid` (decimal digits); `mtime` (decimal seconds, an optional
    fraction). GNU sparse 1.0, the one PAX sparse form, is exactly `GNU.sparse.major=1`,
    `GNU.sparse.minor=0`, `GNU.sparse.name` and `GNU.sparse.realsize` on a regular member,
    with no `path` or `size` record. Every other record is refused, among them `atime`,
    `ctime`, `hdrcharset`, `comment`, `SCHILY.xattr.*` and GNU sparse 0.0 and 0.1. So GNU tar's
    `--format=posix`, which writes `atime` and `ctime`, is refused unless run with
    `--pax-option=delete=atime,delete=ctime`; its `gnu`, `oldgnu`, `ustar` and `v7` formats
    and Python's `tarfile` formats are accepted, except that in the `gnu` and `oldgnu` formats
    (GNU tar's default, and Python's `GNU_FORMAT`) a link whose name and target both pass 100
    bytes needs both an `L` and a `K` header and is refused: write such an archive in PAX
    format, where one `x` header carries both.
  - tarfile, which the helper checks with, must then read exactly the members Go reads: at the
    same positions, with the same names, link names, types, sizes and modes.

  It then refuses absolute paths (as tarfile reads the name and as Go reads it: a directory
  named only by slashes, `/`, `//` or a PAX path `///`, is absolute to Go and refused),
  `..`, links leaving the root, devices and FIFOs (400, also
  for a corrupt gzip body, a negative size, and any archive the helper cannot read or parse,
  such as a malformed tar header or a truncated sparse extension block). It also refuses what
  Go's reader would refuse after extracting the members before it (400): an archive that does
  not end, after the last member it read, at EOF or at a zero block followed by EOF or a
  second zero block (an invalid header after the first member, or a lone zero block before
  more data), and a GNU sparse map whose runs are out of order, overlap or pass the member's
  realsize. Go's reader may still refuse an archive the helper accepted. The known
  classes are: a sparse member whose stored data is not exactly its runs' bytes
  (`archive/tar`'s `errMissData` or `errUnrefData`), or an old GNU sparse map past Go's 1 MiB
  limit; a GNU sparse 1.0 map token that Python's `int()` accepts and Go's `ParseInt` refuses
  (a space before or after the digits, an underscore, a carriage return before the newline),
  which Go reports as `invalid tar header`; and a 1.0 map whose runs need more data than the
  member stores (`unexpected EOF`). The `tar_put` is then a recorded failure, and podman may
  leave in place the members it extracted before failing, all of which the helper checked. A gzip body is
  decompressed as a stream and refused past 256 MiB expanded, as is an archive whose regular
  members expand past 256 MiB in total (a sparse member counts its realsize), or that holds
  more than 65 536 members and sparse runs together (413 `payload_too_large`, no record,
  before any sparse map is built); then it copies with `podman cp`. The expansion and these
  checks run in a helper process in the sandbox's `helpers` cgroup, which writes the plain tar
  into a memfd that becomes `podman cp`'s stdin: the expanded archive is charged to the
  sandbox's `memory.max`, and sandboxd never holds it. A helper that ends without its
  answer (an OOM kill inside that budget, for example) gives 503 `transcript_unavailable` with
  no record. Uploads are taken one at a time, from the check through the copy, so at most one
  expanded archive exists. At most 16 requests receive or hold an upload body: `PUT /tar` and
  `PUT /files` requests from before their body is read until it has arrived, `PUT /tar`
  uploads holding or waiting for that slot, `PUT /files` uploads until their operation ends,
  and `PUT /tar` or `PUT /files` replays waiting for their upload to settle; a 17th gets 429
  `too_many_operations` at once, with its body unread and no record. This bound is
  separate from the 16 in-flight operations, which an accepted upload also counts toward. A
  replay of a settled upload answers from its stored result at once.
  No helper starts for a replay (the same `request_id` and body: the stored result answers) or
  for an upload the state, in-flight or store checks refuse (409, 429 or 503, no record); an
  upload that waited for the slot is checked again before its helper starts.
- `GET /tar` re-roots at `.` (member names and hard-link targets), applies `exclude` (a hard
  link whose target is excluded is excluded too), writes one gzip archive (header mtime 0) into
  the output store and serves exactly those stored bytes; `archive.sha256` covers them and is
  separate from `member_manifest_sha256`.
- An over-cap `GET /files` or `GET /tar` (64 MiB) writes an outcome with
  `error_code: "payload_too_large"` and answers 413 with no bytes.

### Close

- One close per transcript: a `close` accept and its matching `close` outcome.
- `POST /close` is allowed in `bootstrap` and `running`. Once a close is requested or
  TD-originated (`request_id: "self:<sandbox_id>"`), every new request gets 409
  `sandbox_not_running`, also while the close accept still waits for an in-flight `begin` or
  advance. Repeating the accepted close's `request_id` and body returns the
  stored `{close_seq, head_sha256}` (waiting for the outcome). A `POST /close` during or after
  the TD's own close waits for that close, at most 96 s, and answers its
  `{close_seq, head_sha256}` as a completed close does, recording nothing (409
  `sandbox_not_running` if no outcome is recorded by then); any other `POST /close` while a requested
  close runs or after it gets 409 `sandbox_not_running`.
- Requested reasons: `deleted`, `lifetime_expired`. TD-originated: `start_failed` (bootstrap
  deadline, or a failed `begin`), `lifetime_expired`, `monitor_lost` (SIGTERM).
- A failed `begin` is always followed by the self close `start_failed`: a `POST /close` (or a
  SIGTERM) that arrived while that `begin` ran becomes this close, and the `POST /close`
  answers that close's `{close_seq, head_sha256}` once it is signed (409
  `sandbox_not_running` before).
- Running close order: close accept; outcomes of in-flight operations (or `outcome_unknown`
  after 30 s, at once on SIGTERM); a `process_exit {status: "killed"}` for every started
  process still live (all trees killed at once, then the pipes drained together for at most
  2 s in all, 0.5 s on SIGTERM, and helpers still running killed and awaited for at most
  0.5 s; an exit already being recorded is awaited, and an exit whose append failed is
  appended); `egress_end {cut}`
  per open connection; the final `egress_summary`; `egress_health`; the close outcome
  `{records, head_sha256, unknown_outcomes, work_events, egress, reason}`. Nothing follows.
- A close never lands between the `begin` accept and its outcome, nor between an
  `egress_advance` accept and its outcome: a close requested while either runs is accepted
  after its outcome (bounded at 30 s, past which it is settled `outcome_unknown`; at once on
  SIGTERM). Once a close is requested, `POST /egress/advance` gets 409 `sandbox_not_running`.
- An accept whose outcome cannot be recorded is settled `outcome_unknown`, at the latest
  before the close's egress records.
- SIGTERM during a running close cancels its in-flight work and shortens its process drains
  (0.5 s) and its fence to the SIGTERM bounds; sandboxd waits for the close up to 9 s before it
  exits. The kills and drains of live processes fall inside the 5 s in which a SIGTERM close
  is signed.
- `close_seq` is the seq of the close outcome; `head_sha256` is the chain link of that record.
- If the egress link is down, or the egress service does not answer within the fence bound
  (2 s on SIGTERM, 10 s otherwise), sandboxd stops the egress units and writes, as
  `observer: "sandboxd"`, `egress_end {outcome: "lost", bytes_up: null, bytes_down: null}` for
  each accepted connection without an end, a final `egress_summary` and `egress_health {fenced,
  dot_failures: null}`. The summary's `denied_total` and `denied` are the denials the egress
  service reported (below) under every policy revision no recorded summary covered, aggregated
  as the service's own summaries are, once sandboxd has read the link to its end; they are
  `null` (unknown, never 0) when the link never came up, ended on a malformed message, or could
  not be read to its end within 0.5 s of the stop (and in the bootstrap phase). sandboxd first
  half-closes the egress link, so an egress service that survives the stop still sees the drop,
  fences itself and cuts its connections, while the reports it already sent still arrive. The stop is
  `systemctl stop` for 2 s (1 s on SIGTERM), then SIGKILL, then a check that both units are
  inactive (1 s more); `fenced` is true only when that check passed, and `GET /egress` reports
  `fenced: false` while it has not. On SIGTERM one deadline (4.5 s from the signal) bounds the
  fence, the stop and the netns counter read, including a read that was already running when
  the signal arrived; the stop is still requested once it is spent (with 0.5 s), and counters
  not read in time are `null` (unknown).
- The final summary always names sandboxd's own phase: a summary from the egress service for
  another phase (it applied a phase whose transition was settled `outcome_unknown`) is not
  recorded, and the fallback writes the summary instead.
- **Denial reports**. The egress service sends each denial over the link as
  `{"type": "denied", "revision", "reason", "dest", "port"}` (no answer) before the denial takes
  effect: a DNS refusal is answered only once the report is in the kernel, and a refused
  connection reset then; a DNS denial that cannot be reported (the link is lost) gets no answer,
  and a connection whose report the link loses is reset as every connection is once the link is
  lost (the service then fences itself and exits; sandboxd's summary has counts only when it read
  the link to a clean end, so such a report is in them whenever they are known). A report takes
  the summary's own rule for a denial, which the service counts by: a
  `reason` of the closed set, a `dest` of at most 253 characters (empty for a query of the root
  name) and a `port` of at least 1, or null. A connection to port 0, which no record can name, is
  reset without a denial. A report outside the rule can only come from a broken service and is
  a link failure (the fallback, counts `null`). sandboxd keeps
  them per policy revision for the sandbox's life; each summary the service sends names its
  `revision`, and once sandboxd records it the reports of that revision and every earlier one are
  dropped. So when the service dies, or systemd restarts it (sandboxd refuses the new instance,
  which exits before it serves), the fallback's summary still holds its sandbox's denials, each
  in exactly one summary.

- **A shared slot's close** moves the kill earlier: after the final
  `egress_summary` and `egress_health`, sandboxd kills the container's cgroup (`cgroup.kill`, a
  write of its own: a podman started in a slot held at its process limit could not run), runs
  `podman kill --signal=KILL sbx-<id>` and
  confirms the container's exit (`podman container inspect` until it is not running), bounded
  at 2 s (0.5 s on SIGTERM); only then does it read memberd's ledger head `b` (bounded at
  0.5 s); then it appends the event `cotenancy` (sandboxd, `outcome`, no request)
  `{container_stopped, ledger_head: {seq, sha256} | null}` and the close outcome. An exit not
  seen within that bound is `container_stopped: false`; a head not read, or not at or after the slot's
  `slot_open`, is `ledger_head: null`. The kill after the outcome stays, as a no-op. A shared
  slot's SIGTERM deadline for the egress part is 3.5 s instead of 4.5 s, so the close is still
  signed within 5 s. An isolated chain has no `cotenancy`.

### Self-close and deadlines (TD monotonic clock)

- `start_failed` when `POST /begin` has not arrived within `bootstrap_deadline_seconds`.
- `lifetime_expired` at `begin + lifetime_max_seconds`.

## Limits and codes

- 16 in-flight operations; a 17th gets **429 `too_many_operations`** before any record.
  `POST /close` is exempt.
- 32 live background processes; a 33rd `POST /processes` gets **429 `too_many_operations`**
  before any record.
- Request bodies ≤ 64 MiB: exactly 64 MiB is accepted, one byte more is 413
  `payload_too_large` before any record. An upload body (`PUT /files`, `PUT /tar`) is
  read into the operation's own buffer and released with it, never kept on the request an
  idle keep-alive connection still holds.
- The record and output store is bounded at 1 GiB with a 32 MiB terminal reserve. Only
  outcomes of accepted operations, egress end and summary records, the close's final health
  and the close records may use the reserve; an ordinary `egress_health` (service health,
  reconnects) is charged below the line and dropped at it. At the reserve line a new operation, or one whose accept would
  cross it, gets 409 `transcript_full` with no record (not retryable, since a transcript's room is
  never freed); an exec whose next stored chunk would cross it is killed with
  `output_limit_exceeded: true`; a `file_get` or `tar_get` that would cross it ends with
  `error_code: "transcript_unavailable"`.

| HTTP | Codes |
|---|---|
| 400 | `invalid_request` (also an `if_session_sha256` mismatch) |
| 404 | `file_not_found`, `process_not_found`, `output_not_found` |
| 409 | `sandbox_not_running`, `request_id_reused`, `exec_id_reused`, `egress_transition_refused`, `egress_revision_conflict`, `role_refused` (role `runner`), `transcript_full` (the store's reserve line; not retryable) |
| 413 | `payload_too_large` |
| 429 | `too_many_operations` |
| 503 | `transcript_unavailable` |

Error body: `{error_code, message}`.

## States

`bootstrap → running → closed`. Before the `begin` outcome only evidence reads, `POST /begin`
and `POST /close` are served (else 409 `sandbox_not_running`). `begin` runs
`podman start sbx-<id>`, gives the egress service its first phase (`setup` if the plan has
one, else `agent`) and records the outcome with the entered phase and `candidate_started`
(true iff the phase is `agent`).

## Egress

`POST /egress/advance {to, if_revision}`: a revision mismatch gives 409
`egress_revision_conflict`; only `setup → agent`, `agent → grading` (when the plan has
grading) and any running phase `→ closed` are allowed, else 409 `egress_transition_refused`
(no record either way). Only one advance is in flight: a second gets 409
`egress_revision_conflict`; these checks are repeated with the accept, atomically. Then
sandboxd appends the accept, has the egress service swap the policy and cut every open
connection (`egress_end {cut}` each), receives the outgoing phase's `egress_summary`, and
appends the outcome with `cut_connections`. No `egress_accept` is appended between the two.
`candidate_started` becomes true on entering `agent` and never resets.

If the egress service fails the transition (no `applied`, a cut list that does not match the
records, or no summary), sandboxd runs the fallback (the units stopped, `lost` ends, the
outgoing phase's summary with the reported denials, or unknown counters) and settles the advance **failed** with
`error_code: "egress_transition_refused"` (409): the phase and revision do not change, the
candidate does not start, and egress stays fenced for the sandbox's life.

An admission carries the phase and revision its rule decision was made under; sandboxd answers
`retry` when either is stale, and the broker decides again under the current policy.

A connection's `egress_end` comes once both of its directions have ended and each peer has taken
what the kernel still held for it: up to 120 s after the connection's last byte. A connection whose
peer does not take those bytes within 120 s is reset and its end recorded `error`; one still
draining at an advance, a close or a fence is cut and reset like any open connection, and recorded
`cut`.

## Prepared slots

A shared member may prepare a slot before its sandbox exists. The slot's objects are then named
by its **slot token** `slot-<i>-<g>` (slot index `i`, its `g`-th reuse in the boot), its object
key, instead of the sandbox id: the store `/var/lib/containers/sbx/<token>`, the cgroup
`chutes-sandboxes/<token>`, the namespace `sbx-<token>`, the egress units
`chutes-sandbox-egress@<token>` and the egress link socket
`/run/chutes-sandbox/<token>/egress/egress.sock`, whose peer check takes the egress service of
that key. The container (`sbx-<sandbox id>`), the session, the serving leaf and every record keep
the sandbox id. The caller addresses the slot by its port, `8100 + i`; nothing on the wire names
the token.

- **The unit.** `chutes-sandboxd-warm@<token>.service` is `chutes-sandboxd@.service` without
  `LoadCredential=`, running `python -m chutes_sandboxd --warm <token>`. It runs the self-check,
  binds the slot's egress link socket (the slot's egress service, which the agent
  starts next, connects there and waits, fenced), listens on the root-only handoff socket
  `/run/chutes-sandbox/slots/<i>/handoff.sock` (directory 0700, socket 0600) and signals
  `READY=1`: the slot waits there.
- **The handoff.** Only the agent may connect (uid 0 in `chutes-agent.service`); any other peer is
  closed unanswered. It sends one canonical JSON document, then ends its stream:
  `{credentials: {<the seven credential names>: <base64>}, object_key: <token>, schema:
  "chutes.sandbox-warm-handoff.v1"}` (at most 1 MiB). The first connection from the agent takes
  the handoff, whatever it holds; a later one is answered
  `{"reason":"already_handed_off","status":"refused"}`.
- **The start.** sandboxd then starts exactly as a cold one: the self-check, the launch checks of
  a cold shared slot (`sandboxd.json` with `ledger_open` and `image_store`) plus the slot's (a v4
  session with `boundary.mode` `shared_vm` in this token's slot: its index, its port, scratch
  storage; `sandboxd.json` also names the token as `object_key`, the one key it adds),
  `open`, the egress link (served over the socket it bound, taking the waiting service's
  connection with the same peer check) and TLS. Only once it serves and the egress service's
  first health is recorded (what that service's `READY=1` is to a cold start)
  does it answer the agent `{"status":"ok"}` (what `READY=1` is to a cold start), or
  `{"message":…,"status":"failed"}` and exit 78 (a link that does not come within 30 s too). It removes
  the handoff socket after answering. A `SIGTERM` before any handoff ends it with exit 0 and no
  record (the slot was discarded).
- A cold start's `sandboxd.json` names no `object_key`: its unit's instance is its sandbox id.
- **Who prepares them.** The agent's `prepare_slots {discard, images, member_id,
  prepare: [{class, index}], trust_domain}` command, sent by sandbox-api over the agent command
  channel for a trust domain's `warm` setting, on a claimed member of that domain only (another
  member or domain is `body_invalid` or `domain_mismatch`): each `discard` token's ready slot is
  torn down and recorded `slot_discard`; each `prepare` slot is made (its cgroup, store and quota,
  namespace, the `images` held in the member image store, the container of the first image with
  its default process (created, never started), the egress socket, the waiting
  unit and the slot's egress service waiting on it) and recorded `slot_prepare` by memberd (its
  `container_image`, or null), holding its index and capacity from then on. Its ack is
  `{discarded, failed, member_id, prepared}`, `prepared` every ready slot with its token, CPU
  group, images and `slot_prepare` link. A `discard` token that names no ready slot is
  `not_ready`, unless the agent holds its index quarantined (a discard or preparation cut off
  with its record in flight, a failed teardown): that token is `teardown_failed` with its index,
  so sandbox-api's copy keeps the index held. A `start_sandbox` whose index is a ready prepared slot
  of its class takes it (sandbox-api sends it to memberd's `POST /slots/start`, below): the
  container (the prepared one renamed `sbx-<sandbox id>` when the start's create arguments are
  its own, else the prepared one removed and the start's own created), the session and
  `slot_open` (which takes the `slot_prepare` in the ledger) and the handoff above, whose answer
  stands for the egress service's link; a `release_slot` of it tears its objects down by its
  token.
  `release_member` stops a prepared slot's waiting unit (a quarantined untaken one's too) and
  `member_close` ends it. A slot's objects are made and torn down outside the agent's lock (its
  index held meanwhile, never taken), so a start never waits for a preparation or a discard.
  Starts and releases of different slots run side by side too: the agent's lock is held only for the slot table's changes and each ledger append
  (with its session, for a `slot_open`), and each slot index has its own lock. A start whose
  image the member image store does not hold waits for the store's fill (a make-up's fill of
  another image holds it), and only that start waits. A preparation's control-CPU steps (its
  namespace, its units) wait while starts are in flight, at most 2 s, and a command's slots are
  prepared side by side.

## Role runner

A runner TD's session is `chutes.sandbox-session.v4` with role `runner`, always isolated, and its
records are `chutes.sandbox-record.v4` with v2's runner kinds (unchanged; no `cotenancy`). sandboxd holds the key-release key
R (`release.key`, loaded by the runner drop-in; any other role with that credential is refused at
start) and checks the handover's
measured material against the signed session before `open`: the validator CA
(`/etc/containers/certs.d/<task_image.mirror>/ca.crt`, sha256 = `task_image.mirror_ca_sha256`) and
`/etc/chutes-sandbox/platform-endpoints.json` (canonical sha256 =
`egress.platform_endpoints_sha256`).

- **Endpoints.** Only `GET /session`, `/state`, `/records`, `/egress`, `POST /begin` and
  `POST /close` are served. Every other endpoint answers **409 `role_refused`** before its body
  is read and before any record, also after the close.
- **`POST /begin {request_id, caller_kind, if_session_sha256, release}`** (exactly these keys; in
  every other role a `release` key is 400). `release` is the `chutes.runner-key-release.v1`
  envelope; sandboxd opens it against its own session with R. A refused envelope is 400
  `invalid_request` naming the reason (`role`, `session`, `malformed`, `sandbox`, `run`,
  `session_sha256`, `run_spec`, `recipient`, `decrypt`, `plaintext`) before any record. The
  accept's data is `{if_session_sha256, release_sha256, provider, key_generation}`; no secret is
  ever recorded. The release is opened at most once per TD life: an identical resent
  `begin`, also one racing the first, is answered from the stored entry and never opens it
  again; a `begin` with another release is 409 `request_id_reused`.
- **SL-19.** The runner socket `/run/chutes-sandbox/<id>/runner/sandboxd.sock` (bound at
  `/run/chutes-runner/sandboxd.sock`) takes JSON lines of at most 262,144 bytes from the runner
  container's processes only (`SO_PEERCRED`: its cgroup and host uid range; any other peer is
  closed unanswered). Lines are answered once the `begin` outcome is recorded; after a `begin`
  that did not complete, after `runner_exit` and after the close every line is `closed`.
  - `{"op":"handover"}`, once: `{session, session_sha256, run_spec_sha256, api {url, ca_pem},
    platform_endpoints, credential, provider, provider_key}`; writes no record; a second is
    `handover_taken`. sandboxd drops its plaintext copy once the reply is written, and at
    `runner_exit` or the close in any case. A variant run's runner's (session v5) adds `relay
    {address, chain_pem, key_pem}`, and its reply passes one descriptor with `SCM_RIGHTS` on the
    reply's first byte: the model relay's listening TCP socket, which sandboxd makes in the TD's
    network namespace on `relay.address`:18443 at that handover and ends at `runner_exit`,
    only once the TD's measured relay ingress reads back (table `inet chutes_sandbox_relay`:
    the guard that drops every flow its sockets, marked 0x18443, start, `relay_origin_guard`,
    and the port's restriction to the member network, `relay_input`, one of the measured
    platform endpoint networks; and the port in the base ingress policy's `validator_tcp` set);
    otherwise the handover is `closed`. Every other reply, a standard runner's handover
    included, carries no ancillary data.
  - `{"op":"append", kind, stage, data}` → `{seq, chain_sha256, mono_start_ns, mono_end_ns,
    wall_time}` (`APPEND_REPLY_KEYS`): the appended record's `seq`, the chain's head after it, and
    the record's own signed timing, copied from the record (the runner takes a kept record's timing
    from this reply). The append itself is the shared intake only (the envelope, the frozen kind
    list including `run_deadline`, the `call_id` form, accept/outcome pairing, at most 256 open
    accepts, the legal order); record content is never checked here.
    The record is stamped `observer: "runner"`, no request, with sandboxd's clock, and validated
    with `validate_record_v4(mode="intake")`; sandboxd's and the egress service's own records are
    validated in full (`mode="full"`).
  - Error replies are `{error_code, message}`: `invalid_record` (also a line over the bound),
    `transcript_unavailable` (the store's reserve line), `closed`, `handover_taken`. A refused
    line changes neither the chain nor the legal order.
- **The API relay.** The egress link's `init` names the session's
  `egress.api_endpoint`; the egress service relays `127.0.0.1:15002` in the runner's namespace to
  exactly that endpoint. Each relay connection is admitted like a broker connection (phase,
  revision, reserve line) and recorded `egress_accept {conn_id, route: "api", dest:
  "<address>:<port>", phase}` before any byte, then `egress_end`; it counts in the phase's
  `accepted`. A relay admission to another destination, or in any other role, is denied with no
  record.
- **Finishing.** S1, the runner exits: `runner_exit {exit_code,
  oom_kill, cause: "exited"}`, the self-close accept `runner_exited`, then the close. S2, a
  requested close, the lifetime or SIGTERM while the runner lives: the close accept, `podman
  stop --time=10` (a kill at once on SIGTERM), `runner_exit {exit_code: null, oom_kill, cause:
  "close"}`. In both, each runner accept still open is settled
  `{call_id, status: "outcome_unknown", settled_by: "sandboxd", cause}` (`runner_exit` or
  `close`) in accept-seq order after `runner_exit`, then the egress records and the close
  outcome. `unknown_outcomes` counts sandboxd's operations and these settlements, never a
  runner-written `outcome_unknown`. sandboxd never powers the TD off; the evidence reads keep
  answering after the close.

## Shared slots

On a shared shape (`c3-standard-8`, `n2d-standard-32`) each container of the VM's one trust
domain has its own sandboxd, `chutes-sandboxd@<sandbox_id>.service`, with the same API as above.

- **Port.** `8100 + index` (the session's `boundary.slot.port`), from `sandboxd.json`'s
  `listen_port`.
- **`sandboxd.json`** is closed: `{sandbox_id, listen_host, listen_port, storage_mode}` for an
  isolated sandbox; a shared slot's adds `ledger_open` (the `{seq, sha256}` link memberd returned
  for the slot's `slot_open`, whose seq follows the session's `ledger_head_at_start`) and
  `image_store` (the member image store's read-only view, attached to every podman call of the
  slot). Both are accepted on a shared session only and required there; the port must be the
  slot's and the storage mode scratch.
- **`open`'s boundary** is `{"mode": "shared_vm", "ledger_head": <ledger_open>}`: sandboxd takes
  it from `sandboxd.json` and never reads memberd's head for it, so another slot's start cannot
  come in between.
- **The close** kills the container and confirms its exit before it reads `b` (Close, above).
  The signed close outcome `{record, signature}` is written to
  `/run/chutes-sandbox/<object key>/close.json` (root 0600; the sandbox id, or a prepared slot's
  token) for the agent's `slot_close`.

## memberd

`chutes-sandbox-member.service`, one per shared VM, started by the agent's `claim_member`. It keeps
the member ledger, `chutes.sandbox-member-record.v1` records signed by the ledger key L the
attested member session names (`member_open` at seq 0, then `slot_prepare`, `slot_open`,
`slot_close`, `slot_discard` and `member_close`; `slot_prepare` and `slot_discard` are the
prepared slots' kinds), and
checks every record with the member ledger's walk rules before it signs it.

- **HTTPS** `https://<member internal IP>:8001`, TLS 1.3, served with memberd's leaf (a P-256
  `serverAuth` leaf signed by the boot key, carrying `{member_id, claim_request_sha256,
  issuer_spki_sha256}` under `SANDBOX_MEMBER_LEAF_OID`; the caller checks it with
  `verify_member_leaf` before it writes a byte) and the pinned sandbox-api client certificate, as
  sandboxd. Nothing here appends to the ledger:

  | Endpoint | Response |
  |---|---|
  | `GET /member/session` | `{session, signature, issuer_cert_pem, serving_cert_pem}` |
  | `GET /member/ledger` | `?from_seq=&limit≤1000`: `{records: [{record, signature}], head}` |
  | `GET /member/head` | `{head: {seq, sha256}, live, state: "open" \| "sealed"}` |
  | `POST /slots/start` | a warm `start_sandbox`, relayed byte for byte to the agent's start socket `/run/chutes-sandbox/agent/start.sock`; `200` with the agent's ack bytes unchanged, or memberd's own error `{error_code, message}`: `413 body_too_large`, `503 agent_unavailable`, `504 agent_timeout`, `502 agent_no_answer`. Resend the same bytes after 502, 503 or 504; 413 is definitive. The agent serves its start socket from its `claim_member` until its `release_member`; a relayed start is its command handler's `start_sandbox` (every check, a restarted agent's refusal too) |

- **Local socket** `/run/chutes-sandbox/member/ledger.sock` (0600; its directory root 0700): one
  JSON line per connection. A peer is admitted by `SO_PEERCRED` only: uid 0 and its unified
  cgroup the agent's unit `chutes-agent.service` (`head` and `append`) or a slot's
  `chutes-sandboxd@<sandbox_id>.service` or `chutes-sandboxd-warm@<slot token>.service` (`head`
  only). `{"op": "head"}` answers `{status: "ok", head, live, state}`; `{"op": "append", kind,
  data, expect_head}` (the agent's compare-and-append) answers `{status: "ok", link}` with the
  link after the new record, `stale` with the current head when the head is not `expect_head`,
  `sealed` after `member_close`, or `refused` with a reason for a record the ledger's rules
  refuse (nothing is signed then).
- **SIGTERM** seals an open ledger with `member_close {reason: "sigterm"}`; memberd keeps no other
  state and never powers the VM off itself.
- **The member's own readings**. Each `slot_open` names the slot's inode limit as
  the agent read it back (`inode_limit`) and the effective CPUs of `chutes-control.slice` and
  `chutes-sandbox-egress.slice` at that open (`control_cpus_effective`, which the walk requires
  inside the shape's control CPUs); each `slot_close` and every `member_close` (memberd's own
  on SIGTERM too) name the egress slice's OOM counters (`egress_slice_oom`: `memory.events` `oom`
  and `oom_kill`, and `memory.events.local`'s `oom` as `local_oom`, the times the slice itself
  reached its `MemoryMax`), or null when they cannot be read (`chutes_sandbox_member.slices`).
  `memory.events.local`'s `oom_kill` is not reported: a kill counts in the
  victim's own cgroup, a broker's service below the slice, so the slice's own would always read 0.
- **Loss.** The ledger lives only in memberd, which never restarts (`Restart=no`). If its unit
  fails (a crash, or the OOM killer), `FailureAction=poweroff` powers the VM off: sandbox-api sees
  the member lost, and ledger records it had not synced are gone with it.

## Values consumers must handle

These SL-08 and SL-09 values are part of the contract; every consumer handles them.

- **`fenced: false`** in the close's final `egress_health` (`observer: "sandboxd"`) and in
  `GET /egress`: the fallback could not verify that the egress units stopped. It is an egress
  failure of the TD (SL-05's `egress_fenced` detail derives from it), never a fenced sandbox.
- A failed `egress_advance` outcome with `error_code: "egress_transition_refused"` (409): the
  egress service failed the transition; the phase and revision did not change.
- After `DELETE /processes/{exec_id}`, the exec's status `cancelled` with `signal: 9` (its
  process tree was signalled; `killed: true`), `cancelled` with `signal: null` (cancelled
  before it started, so nothing ran or was signalled; `killed: false`), or `outcome_unknown`
  with `killed: false` when the exec's process was never identified and signalled.
- `null` `udp_drops`/`icmp_drops` in an `egress_summary` (and the close outcome's egress
  totals): the counters were unknown (a failed read, or past the SIGTERM deadline), never 0.
