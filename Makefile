# make deps     chutes-vm-images at VM_IMAGES_COMMIT under .deps/ (the tests' chutes-agent, chutes-guest-common
#               and chutes-guest-services)
# make venv     the project virtual environment (.venv) from pyproject.toml and poetry.lock
# make test     the unit and host tests
# make scan     the strict publication scan of HEAD's tree with publication-allow.json
#               (PUBLICATION_SCAN=<path of publication_scan.py>)
SHELL := /bin/bash -e -o pipefail
POETRY ?= poetry
PYTEST ?= $(POETRY) run pytest
VM_IMAGES_URL ?= https://github.com/chutesai/chutes-vm-images.git
VM_IMAGES_COMMIT := d269ee7088eaf95d435ff91a08017294dd74e633
DEPS := .deps/chutes-vm-images
# The shared test helpers (the runtime packages' source roots are added by
# tests/unit/sandbox/conftest.py).
TEST_PYTHONPATH := tests/unit:.
PUBLICATION_SCAN ?=
PUBLICATION_ALLOW := publication-allow.json

.PHONY: deps venv test scan clean

deps: $(DEPS).commit

$(DEPS).commit: Makefile
	rm -rf -- ./$(DEPS) ./$(DEPS).commit
	git init -q ./$(DEPS)
	git -C ./$(DEPS) fetch -q --depth 1 $(VM_IMAGES_URL) $(VM_IMAGES_COMMIT)
	git -C ./$(DEPS) checkout -q --detach FETCH_HEAD
	test "$$(git -C ./$(DEPS) rev-parse HEAD)" = $(VM_IMAGES_COMMIT)
	echo $(VM_IMAGES_COMMIT) > $@

venv: .venv/.installed

.venv/.installed: pyproject.toml poetry.lock $(DEPS).commit
	$(POETRY) install --no-interaction
	touch $@

test: venv
	PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=$(TEST_PYTHONPATH) $(PYTEST) -q -p no:cacheprovider \
		tests/unit tests/host

scan:
	test -n "$(PUBLICATION_SCAN)" || { echo "make scan PUBLICATION_SCAN=<path of publication_scan.py>" >&2; exit 2; }
	python3 -I $(PUBLICATION_SCAN) scan --repo . --rev HEAD --allow $(PUBLICATION_ALLOW) --strict-allow

clean:
	rm -rf -- ./.venv ./.deps
