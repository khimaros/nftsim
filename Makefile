# the UML kernel and rootfs live in ~/.local/share/nftsim and are shared by
# every checkout and `cargo install`, so no target here touches them
CLEAN_BUILD := target
RELEASE_BIN := target/release/nftsim

build:
	cargo build --release
.PHONY: build

lint:
	cargo clippy --release --all-targets
	shellcheck res/*.sh test.sh
	ruff check tests scripts
	python3 -m unittest tests/test_release_workflow.py
.PHONY: lint

test: build
	./test.sh
.PHONY: test

test-e2e: build
	python3 -m unittest discover -s tests/e2e -v
.PHONY: test-e2e

precommit: lint
	cargo test --release
.PHONY: precommit

bump:
	python3 scripts/bump.py $(if $(LEVEL),--level $(LEVEL)) $(if $(VERSION),--version $(VERSION))
.PHONY: bump

clean-build:
	rm -rf $(CLEAN_BUILD) dist .ruff_cache
	find tests -type d -name __pycache__ -exec rm -rf {} +
.PHONY: clean-build

# everything but the release binary
clean-intermediates:
	[ ! -d target ] || find target -mindepth 1 ! -path $(RELEASE_BIN) \
		! -path target/release ! -path target/CACHEDIR.TAG -delete
	rm -rf .ruff_cache
	find tests -type d -name __pycache__ -exec rm -rf {} +
.PHONY: clean-intermediates

clean: clean-build
.PHONY: clean
