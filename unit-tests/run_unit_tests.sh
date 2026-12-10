#!/bin/bash
# Builds and runs the unit tests. Requires BOLOS_SDK, cmake, libcmocka-dev and libssl-dev.

set -e

cd "$(dirname "$0")"
cmake -Bbuild -H.
make -C build
CTEST_OUTPUT_ON_FAILURE=1 make -C build test
