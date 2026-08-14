#!/usr/bin/env bash
set -euo pipefail

if command -v cmake >/dev/null 2>&1; then
  cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
  cmake --build build --parallel
  ctest --test-dir build --output-on-failure
  exit 0
fi

mkdir -p build
common_sources=(
  src/core/uid.cpp
  src/core/entity_resolver.cpp
  src/core/ocsf_normalizer.cpp
  src/core/graph_builder.cpp
  src/core/detection_engine.cpp
  src/core/pipeline.cpp
)

g++ -std=c++20 -Wall -Wextra -Wpedantic -Iinclude \
  "${common_sources[@]}" tests/pipeline_test.cpp -o build/agent-edr-core-test
g++ -std=c++20 -Wall -Wextra -Wpedantic -Iinclude \
  "${common_sources[@]}" apps/demo/main.cpp -o build/agent-edr-demo

./build/agent-edr-core-test
