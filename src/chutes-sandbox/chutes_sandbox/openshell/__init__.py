"""The OpenShell sandbox variant on the TD side (``sandbox_variant: "openshell"``).

The placement is ``podman-service-v1``. The modules:

* ``release``: the pinned OpenShell release (NVIDIA's tarball and checksum-file digests, the
  unpacked binary digests) and its install check;
* ``images``: the supervisor and runtime OCI images, built offline and deterministically from
  the pinned binaries;
* ``layout``: the per-sandbox paths, units, ports and names;
* ``configs``: the per-sandbox Podman service's ``containers.conf`` override, ``storage.conf``
  and precreate hook, and the gateway TOML, with their digests;
* ``hook``: the precreate OCI hook program (stdlib only, run by Podman);
* ``telemetry``: the startup refusal unless telemetry is off;
* ``nss``: the host name-service sources a process in the egress netns may consult;
* ``readback``: the posture read-back of both containers before the first command;
* ``gateway``: the TD-local gateway's client (the pinned CLI inside the egress netns);
* ``capture``: the decision-log capture (the supervisor's stderr and the gateway's OCSF file);
* ``otlp``: sandboxd's loopback OTLP sink;
* ``handoff``: the fresh root grader from sandboxd's own store (hosted agent sandboxes);
* ``credentials``: the sealed credential release's helper process;
* ``lifecycle``: the variant's start, ready and teardown sequence.
"""
