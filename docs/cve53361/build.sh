#!/bin/sh
# Build the Honor HES-W00 (g890797cbdad4, 6.12.81) port of CVE-2026-53361.
# Includes the KernelSU / SukiSU Nova manager handoff (--handoff) and the
# diagnostic --stage=1/2/3 modes. Tested with zig 0.17.1 (zig c++, no NDK needed).
set -e
cd "$(dirname "$0")"
zig c++ -target aarch64-linux-musl -static -O2 -pthread -o exp53361 exp53361_hes.cc
ls -l exp53361