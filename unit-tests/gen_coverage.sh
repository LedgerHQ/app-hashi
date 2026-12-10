#!/bin/bash
# Generates the coverage report of the unit tests. Run it after run_unit_tests.sh, from this
# directory. Requires lcov.

set -x
set -e

BUILD_DIRECTORY=$(realpath build/)

lcov --directory . -b "${BUILD_DIRECTORY}" --capture --initial -o coverage.base &&
lcov --rc lcov_branch_coverage=1 --directory . -b "${BUILD_DIRECTORY}" --capture -o coverage.capture &&
lcov --directory . -b "${BUILD_DIRECTORY}" --add-tracefile coverage.base --add-tracefile coverage.capture -o coverage.info &&
lcov --directory . -b "${BUILD_DIRECTORY}" --extract coverage.info '*/src/hashi_*' '*/src/main.c' -o coverage.info &&
echo "Generated 'coverage.info'." &&
lcov --list coverage.info &&
genhtml coverage.info -o coverage

rm -f coverage.base coverage.capture
