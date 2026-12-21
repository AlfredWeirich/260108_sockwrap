#!/usr/bin/env bash
set -euo pipefail

echo "==> Checking all feature combinations..."
cargo check --all-targets --no-default-features
cargo check --all-targets --features postcard
cargo check --all-targets --features rkyv
cargo check --all-targets --all-features

echo "==> Running clippy..."
cargo clippy --all-targets --no-default-features -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings

echo "==> Running tests (no default features)..."
cargo test --no-default-features

echo "==> Running tests (postcard)..."
cargo test --features postcard

echo "==> Running tests (rkyv)..."
cargo test --features rkyv

echo "==> Running tests (all features)..."
cargo test --all-features

echo "==> All checks and tests passed!"
