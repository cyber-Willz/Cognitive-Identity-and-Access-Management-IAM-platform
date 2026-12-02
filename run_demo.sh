#!/usr/bin/env bash
# Build, run the red-team replay, then start the console on http://127.0.0.1:8088
set -euo pipefail
cargo build --release -p iam_sim -p iam_server
./target/release/iam_sim                      # writes out/REDTEAM_REPORT.md
export IAM_ADMIN_TOKEN="${IAM_ADMIN_TOKEN:-labtoken}"
echo "console: http://127.0.0.1:8088   (admin token: $IAM_ADMIN_TOKEN)"
./target/release/iam_server --demo
