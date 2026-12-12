"""Build-time tool of the OpenShell variant (roles/sandbox-node/tasks/openshell.yml).

On the build VM, with the image's own interpreter and the installed sandbox packages:

1. checks every downloaded checksum file and tarball against the pin (``release``), unpacks each
   binary, checks its sha256 and installs it 0555 under ``--bin-dir``;
2. writes the runtime and supervisor images (``images``: one deterministic layer each; the
   supervisor's carries the library closure ``ldd`` lists on this image, the image's CA bundle
   and a files-only ``/etc``) each to its own OCI archive in ``--archive-dir`` (the image's
   measured ``/opt/chutes-openshell/images``: ``runtime.tar``, ``supervisor.tar``, byte-reproducible);
3. writes the image record (``{runtime, supervisor}``: each archive's sha256 and image id) and the
   release record (the pin, the image record and the configuration renderer's sha256) the
   inventory record lists.

Nothing runs podman at build and the image carries no podman store (a store loaded at build is
not reproducible): each variant start loads the archives into that sandbox's own store and holds
it to the image record (``chutes_sandbox.openshell.lifecycle.load_images``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def main(argv: list) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--downloads", required=True, type=Path)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--archive-dir", required=True, type=Path)
    parser.add_argument("--images-record", required=True, type=Path)
    parser.add_argument("--release-record", required=True, type=Path)
    parser.add_argument("--ca-bundle", required=True, type=Path)
    arguments = parser.parse_args(argv)

    from chutes_sandbox.openshell import configs, images, release

    installed = release.install(arguments.downloads, arguments.bin_dir)
    runtime = images.runtime_image(
        release.binary_path("sandbox", arguments.bin_dir).read_bytes()
    )
    supervisor_binary = release.binary_path("supervisor", arguments.bin_dir)
    ldd = subprocess.run(
        ["/usr/bin/ldd", str(supervisor_binary)],
        check=True,
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin", "LANG": "C"},
    ).stdout
    libraries = {path: Path(path).read_bytes() for path in images.ldd_closure(ldd)}
    supervisor = images.supervisor_image(
        supervisor_binary.read_bytes(), libraries, arguments.ca_bundle.read_bytes()
    )
    record = images.write_archives(
        arguments.archive_dir, {"runtime": runtime, "supervisor": supervisor}
    )
    arguments.images_record.write_text(
        json.dumps(record, sort_keys=True) + "\n", "ascii"
    )
    document = dict(release.pin_table())
    document["installed"] = installed
    document["images"] = record
    document["references"] = {
        "runtime": images.RUNTIME_REFERENCE,
        "supervisor": images.SUPERVISOR_REFERENCE,
    }
    document["supervisor_libraries"] = {
        path: hashlib.sha256(data).hexdigest()
        for path, data in sorted(libraries.items())
    }
    document["configs_renderer_sha256"] = hashlib.sha256(
        Path(configs.__file__).read_bytes()
    ).hexdigest()
    arguments.release_record.write_text(
        json.dumps(document, sort_keys=True, indent=1) + "\n", "ascii"
    )
    print(json.dumps(record, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
