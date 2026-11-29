default:
    @just --list

fmt:
    cargo fmt --all

lint:
    cargo clippy --all-features -- -D warnings

test:
    cargo nextest run --no-fail-fast --all-features

build:
    cargo build --all-features

coverage:
    cargo llvm-cov nextest --all-features

check: fmt lint test

clean:
    cargo clean

docs:
    cargo doc --all-features --no-deps --open

update:
    cargo update
