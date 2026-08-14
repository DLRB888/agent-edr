cmake_minimum_required(VERSION 3.20)

project(agent_edr VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(AGENT_EDR_BUILD_TESTS "Build unit tests" ON)

if(MSVC)
    add_compile_options(/W4 /permissive-)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

add_library(agent_edr_core
    src/core/capabilities.cpp
    src/core/uid.cpp
    src/core/entity_resolver.cpp
    src/core/ocsf_normalizer.cpp
    src/core/graph_builder.cpp
    src/core/detection_engine.cpp
    src/core/pipeline.cpp
    src/integrations/sandbox_execution_correlator.cpp
    src/integrations/sandbox_ipc_protocol.cpp
    src/integrations/workbuddy_context.cpp
)

target_include_directories(agent_edr_core PUBLIC include)

add_executable(agent-edr-demo apps/demo/main.cpp)
target_link_libraries(agent-edr-demo PRIVATE agent_edr_core)

add_executable(agent-edr-injection-review apps/injection-review/main.cpp)
target_link_libraries(agent-edr-injection-review PRIVATE agent_edr_core)

if(WIN32)
    add_library(agent_edr_windows
        src/platform/windows/binding_journal.cpp
        src/platform/windows/etw_collector.cpp
        src/platform/windows/execution_broker.cpp
        src/platform/windows/sandbox_ipc_bridge.cpp
        src/platform/windows/threat_intelligence_collector.cpp
        src/platform/windows/windows_agent_runtime.cpp
        src/platform/windows/windows_identity.cpp
    )
    target_include_directories(agent_edr_windows PUBLIC include)
    target_link_libraries(agent_edr_windows PRIVATE agent_edr_core advapi32 ole32 tdh wevtapi)

    add_executable(agent-edr-agent apps/agent-sensor/main.cpp)
    target_link_libraries(agent-edr-agent PRIVATE agent_edr_windows)

    add_executable(agent-edr-workbuddy-proxy apps/workbuddy-proxy/main.cpp)
    target_link_libraries(agent-edr-workbuddy-proxy PRIVATE agent_edr_windows)

    add_executable(agent-edr-sandbox-relay apps/sandbox-relay/main.cpp)
    target_link_libraries(agent-edr-sandbox-relay PRIVATE agent_edr_windows)

    add_executable(agent-edr-sensor apps/windows-sensor/main.cpp)
    target_link_libraries(agent-edr-sensor PRIVATE agent_edr_windows)

    add_executable(agent-edr-injection-simulator apps/injection-simulator/main.cpp)

    add_executable(agent-edr-injection-smoke apps/injection-smoke/main.cpp)
    target_link_libraries(agent-edr-injection-smoke PRIVATE agent_edr_windows)

    add_executable(agent-edr-etw-metadata-probe apps/etw-metadata-probe/main.cpp)
    target_link_libraries(agent-edr-etw-metadata-probe PRIVATE ole32 tdh)
endif()

if(AGENT_EDR_BUILD_TESTS)
    enable_testing()
    add_executable(agent-edr-core-test tests/pipeline_test.cpp)
    target_link_libraries(agent-edr-core-test PRIVATE agent_edr_core)
    add_test(NAME agent-edr-core-test COMMAND agent-edr-core-test)
    set_tests_properties(agent-edr-core-test PROPERTIES TIMEOUT 15)

    if(WIN32)
        add_executable(agent-edr-marker-helper tests/marker_process.cpp)

        add_executable(agent-edr-sandbox-backend-test-helper tests/sandbox_backend.cpp)
        target_link_libraries(agent-edr-sandbox-backend-test-helper PRIVATE agent_edr_core)

        add_executable(agent-edr-sandbox-relay-test tests/sandbox_relay_test.cpp)
        target_link_libraries(agent-edr-sandbox-relay-test PRIVATE agent_edr_windows)
        add_executable(agent-edr-injection-target tests/injection_target.cpp)
        add_executable(agent-edr-windows-test tests/windows_process_test.cpp)
        target_link_libraries(agent-edr-windows-test PRIVATE agent_edr_windows)
        add_test(
            NAME agent-edr-windows-test
            COMMAND agent-edr-windows-test
                $<TARGET_FILE:agent-edr-marker-helper>
                ${CMAKE_CURRENT_BINARY_DIR}/m1-test-runtime
                $<TARGET_FILE:agent-edr-workbuddy-proxy>
        )
        set_tests_properties(agent-edr-windows-test PROPERTIES RUN_SERIAL TRUE TIMEOUT 30)

        add_test(
            NAME agent-edr-sandbox-relay-test
            COMMAND agent-edr-sandbox-relay-test
                $<TARGET_FILE:agent-edr-sandbox-relay>
                $<TARGET_FILE:agent-edr-sandbox-backend-test-helper>
                ${CMAKE_CURRENT_BINARY_DIR}/test-runtime
        )
        set_tests_properties(agent-edr-sandbox-relay-test
            PROPERTIES RUN_SERIAL TRUE TIMEOUT 30)

        add_test(
            NAME agent-edr-injection-simulator-test
            COMMAND agent-edr-injection-simulator
                $<TARGET_FILE:agent-edr-injection-target>
                ${CMAKE_CURRENT_BINARY_DIR}/m1-test-runtime/injection-target.marker
        )
        set_tests_properties(agent-edr-injection-simulator-test PROPERTIES TIMEOUT 15)
    endif()
endif()
