#include "agent_edr/platform/windows_agent_runtime.hpp"
#include "agent_edr/platform/windows_identity.hpp"

#define NOMINMAX
#include <Windows.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <utility>

using namespace std::chrono_literals;

namespace {

std::atomic<bool> stop_requested{};

BOOL WINAPI console_handler(DWORD control_type) {
    if (control_type == CTRL_C_EVENT || control_type == CTRL_BREAK_EVENT ||
        control_type == CTRL_CLOSE_EVENT) {
        stop_requested.store(true);
        return TRUE;
    }
    return FALSE;
}

std::filesystem::path default_journal() {
    wchar_t buffer[32'768]{};
    const auto length = GetEnvironmentVariableW(L"LOCALAPPDATA", buffer, std::size(buffer));
    if (length == 0 || length >= std::size(buffer)) {
        return std::filesystem::temp_directory_path() / "agent-edr-runtime" /
               "execution-bindings.jsonl";
    }
    return std::filesystem::path(std::wstring_view(buffer, length)) / "AgentEDR" /
           "execution-bindings.jsonl";
}

std::filesystem::path acknowledgement_directory(const std::filesystem::path& journal) {
    wchar_t buffer[32'768]{};
    const auto length = GetEnvironmentVariableW(L"AGENT_EDR_BINDING_ACK_DIRECTORY", buffer,
                                                std::size(buffer));
    if (length > 0 && length < std::size(buffer)) {
        return std::filesystem::path(std::wstring_view(buffer, length));
    }
    return journal.parent_path() / "binding-acks";
}

void print_finding(const agent_edr::Finding& finding) {
    std::cout << "finding_uid=" << finding.finding_uid << '\n'
              << "rule_uid=" << finding.rule_uid << '\n'
              << "assessment=" << finding.assessment << '\n'
              << "session_uid=" << finding.agent_context.session_uid << '\n'
              << "tool_call_uid=" << finding.agent_context.tool_call_uid << '\n'
              << "evidence_count=" << finding.evidence_event_uids.size() << "\n\n";
}

}  // namespace

int wmain(int argument_count, wchar_t* arguments[]) {
    if (argument_count > 2) {
        std::wcerr << L"usage: agent-edr-sensor [binding-journal]\n";
        return 2;
    }
    const auto journal =
        argument_count == 2 ? std::filesystem::path(arguments[1]) : default_journal();
    const auto acknowledgements = acknowledgement_directory(journal);

    if (!SetConsoleCtrlHandler(console_handler, TRUE)) {
        std::cerr << "failed to install the sensor stop handler\n";
        return 1;
    }

    try {
        agent_edr::WindowsAgentConfig config;
        config.device_uid = agent_edr::windows_device_uid();
        config.boot_uid = agent_edr::windows_boot_uid();
        config.binding_journal = journal;
        config.watch_binding_journal = true;
        config.replay_existing_bindings = true;
        config.binding_acknowledgement_directory = acknowledgements;
        // TI stays frozen until a protected service boundary is provisioned.
        config.enable_threat_intelligence = false;
        agent_edr::WindowsAgentRuntime runtime(std::move(config));
        runtime.start();
        const auto startup = runtime.snapshot();
        std::cout << "Agent EDR sensor is running. Press Ctrl+C to stop.\n"
                  << "binding_journal=" << journal.string() << '\n'
                  << "binding_acknowledgements=" << acknowledgements.string() << '\n'
                  << "device_uid=" << agent_edr::windows_device_uid() << '\n'
                  << "boot_uid=" << agent_edr::windows_boot_uid() << '\n'
                  << "runtime_ready=" << (startup.runtime.ready ? "true" : "false") << '\n';
        for (const auto& capability : startup.runtime.capabilities) {
            std::cout << "capability." << capability.uid << '='
                      << agent_edr::capability_state_name(capability.state) << '\n';
        }
        std::cout << '\n';

        std::size_t printed_findings = 0;
        while (!stop_requested.load()) {
            const auto snapshot = runtime.snapshot();
            while (printed_findings < snapshot.findings.size()) {
                print_finding(snapshot.findings[printed_findings++]);
            }
            std::this_thread::sleep_for(200ms);
        }

        runtime.stop();
        const auto snapshot = runtime.snapshot();
        while (printed_findings < snapshot.findings.size()) {
            print_finding(snapshot.findings[printed_findings++]);
        }
        std::cout << "process_etw_received=" << snapshot.collector.events_received << '\n'
                  << "process_etw_lost=" << snapshot.collector.events_lost << '\n'
                  << "threat_etw_received=" << snapshot.threat_intelligence.events_received
                  << '\n'
                  << "threat_etw_lost=" << snapshot.threat_intelligence.events_lost << '\n'
                  << "binding_records_read=" << snapshot.binding_journal.records_read << '\n'
                  << "bindings_emitted=" << snapshot.binding_journal.bindings_emitted << '\n'
                  << "binding_parse_failures=" << snapshot.binding_journal.parse_failures << '\n'
                  << "binding_callback_failures=" << snapshot.binding_journal.callback_failures
                  << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Agent EDR sensor failed: " << error.what() << '\n';
        return 1;
    }
}
