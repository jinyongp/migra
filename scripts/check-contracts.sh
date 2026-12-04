#!/bin/sh
# Final integration group. Run only after all implementation work units finish.
# Project entry point: devtools run check:contracts.
set -eu

contract_root=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
cd "$contract_root"

cargo fmt --all -- --check
cargo check --workspace --lib --no-default-features --locked
cargo run -p migra-contracts --features schema --example export_schemas --locked -- --check
cargo run -p migra-platform --features schema --example export_schemas --locked -- --check
cargo run -p migra-adapter-postgres --features schema --example export_payload_schemas --locked -- --check
cargo run -p migra-contracts --example export_registry --locked -- --check
python3 -B -m unittest discover -s scripts -p test_fixture_tests.py
cargo test --workspace --all-targets --all-features --locked --no-fail-fast
cargo test --workspace --doc --all-features --locked --no-fail-fast
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
