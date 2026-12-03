default:
    @just --list

fmt:
    cargo fmt --all

lint:
    cargo clippy --all-features -- -D warnings

test: test-default-features test-aws-lc-features

test-default-features:
    cargo nextest run --no-fail-fast

test-aws-lc-features:
    cargo nextest run --no-fail-fast --no-default-features --features aws_lc_rs

build:
    cargo build --all-features

coverage:
    cargo llvm-cov nextest

check: fmt lint test

clean:
    cargo clean

docs:
    cargo doc --all-features --no-deps --open

update:
    cargo update
