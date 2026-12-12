# chutes-sandbox-runtime

The sandbox runtime of the Chutes sandbox member images: the Python packages that run inside a
sandbox member's confidential VM, and their tests. chutes-vm-images builds the images; it holds this
repository as the submodule `external/chutes-sandbox-runtime`, and its sandbox-node role installs the
packages from there.

| Package | What it is |
|---|---|
| `src/chutes-sandbox` (`chutes_sandbox`) | The agent side: `start_sandbox`, the sandbox's container, resources, storage and network namespace. `tools/` holds the build helpers the role runs on the build VM, the measurement gates for development builds, and the pin-set renderer |
| `src/chutes-sandboxd` (`chutes_sandboxd`) | sandboxd, the per-sandbox TLS service that records every operation before it takes effect (`API.md`) |
| `src/chutes-sandbox-common` (`chutes_sandbox_common`) | The shared sandbox contract modules: the session, the egress plan and the OpenShell policy compiler |
| `src/chutes-sandbox-egress` (`chutes_sandbox_egress`) | The egress service: the VM's resolver and the checked egress broker |
| `src/chutes-sandbox-member` (`chutes_sandbox_member`) | memberd, the shared VM's member ledger service |

[docs/sandbox-class.md](docs/sandbox-class.md) describes the sandbox class, and
[docs/contract-labels.md](docs/contract-labels.md) the contract labels (`SL-07`, `SL-19`, ...) the
code and documents cite.

## chutes-vm-images

The session-start and container code (`chutes_sandbox.start`, `chutes_sandbox.container`) imports
`chutes_agent` from chutes-vm-images; in an image both are installed in one environment. The tests
take `chutes-agent`, `chutes-guest-common` and `chutes-guest-services` from the chutes-vm-images commit
the Makefile pins (`VM_IMAGES_COMMIT`), which `make deps` checks out under `.deps/`.

`src/chutes-sandbox/tools/render_pin_set.py` reads SEV-SNP event logs with chutes-vm-images'
`guest-tools/scripts/tdx-ccel.py`: by default the one of the chutes-vm-images checkout that holds this
repository as its submodule, or the one `--ccel-parser` names.

## Tests

```bash
make test        # runs make deps and make venv; needs Poetry 2.4.1 and CPython 3.12
```

## Licence

PolyForm Shield License 1.0.0 (`LICENSE`); the third-party material is listed in `NOTICE`.
