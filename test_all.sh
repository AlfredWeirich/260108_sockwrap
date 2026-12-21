#!/usr/bin/env bash
set -euo pipefail

echo "==> Checking all feature combinations..."
cargo check --all-targets --no-default-features
cargo check --all-targets --features postcard
cargo check --all-targets --features rkyv
cargo check --all-targets --features tokio
cargo check --all-targets --features tracing
cargo check --all-targets --features "tokio tracing"
cargo check --all-targets --all-features

echo "==> Running clippy across all feature combinations..."
cargo clippy --all-targets --no-default-features -- -D warnings
cargo clippy --all-targets --features postcard -- -D warnings
cargo clippy --all-targets --features rkyv -- -D warnings
cargo clippy --all-targets --features tokio -- -D warnings
cargo clippy --all-targets --features tracing -- -D warnings
cargo clippy --all-targets --features "tokio tracing" -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings

echo "==> Checking rustdoc (no warnings / no broken links)..."
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

echo "==> Running tests (no default features)..."
cargo test --no-default-features

echo "==> Running tests (postcard)..."
cargo test --features postcard

echo "==> Running tests (rkyv)..."
cargo test --features rkyv

echo "==> Running tests (tokio)..."
cargo test --features tokio

echo "==> Running tests (all features)..."
cargo test --all-features

echo "==> All checks, docs, and tests passed!"
