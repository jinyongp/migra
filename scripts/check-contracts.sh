#!/bin/sh
# Contract checks only. Requires the pinned Rust toolchain and resolved crates.
# Project entry point: devtools run check:contracts.
set -eu

contract_root=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
cd "$contract_root"

cargo fmt --all -- --check
cargo check --workspace --lib --no-default-features --locked
cargo run -p migra-contracts --features schema --example export_schemas --locked -- --check
cargo run -p migra-platform --features schema --example export_schemas --locked -- --check
cargo run -p migra-contracts --example export_registry --locked -- --check
cargo test --workspace --all-targets --features schema --locked
cargo test --workspace --doc --features schema --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
