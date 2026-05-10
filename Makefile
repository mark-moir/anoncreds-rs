.PHONY: build
build:
	cargo build

.PHONY: build-vca
build-vca:
	cargo build -F vca

.PHONY: test
test:
	cargo test

.PHONY: test-vca
test-vca:
	cargo test -Fvca

.PHONY: clean
clean:
	cargo clean
