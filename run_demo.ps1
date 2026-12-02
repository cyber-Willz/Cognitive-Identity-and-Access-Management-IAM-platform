# Build, run the red-team replay, then start the console on http://127.0.0.1:8088
$ErrorActionPreference = "Stop"
cargo build --release -p iam_sim -p iam_server
.\target\release\iam_sim.exe                  # writes out\REDTEAM_REPORT.md
if (-not $env:IAM_ADMIN_TOKEN) { $env:IAM_ADMIN_TOKEN = "labtoken" }
Write-Host "console: http://127.0.0.1:8088   (admin token: $env:IAM_ADMIN_TOKEN)"
.\target\release\iam_server.exe --demo
