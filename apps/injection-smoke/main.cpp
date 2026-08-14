#include "agent_edr/platform/windows_agent_runtime.hpp"
#include "agent_edr/platform/windows_identity.hpp"

#define NOMINMAX
#include <Windows.h>
#include <process.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace std::chrono_literals;

namespace {

std::wstring quote_argument(std::wstring_view argument) {
    std::wstring result{L'"'};
    std::size_t backslashes = 0;
    for (const auto character : argument) {
        if (character == L'\\') {
            ++backslashes;
            continue;
        }
        if (character == L'"') {
            result.append(backslashes * 2 + 1, L'\\');
            result.push_back(L'"');
            backslashes = 0;
            continue;
        }
        result.append(backslashes, L'\\');
        backslashes = 0;
        result.push_back(character);
    }
    result.append(backslashes * 2, L'\\');
    result.push_back(L'"');
    return result;
}

std::string utf8_from_wide(std::wstring_view value) {
    const auto required = WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        return "unknown";
    }
    std::string result(static_cast<std::size_t>(required), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(),
                        required, nullptr, nullptr);
    return result;
}

std::wstring wide_from_utf8(std::string_view value) {
    const auto required = MultiByteToWideChar(CP_UTF8, 0, value.data(),
                                               static_cast<int>(value.size()), nullptr, 0);
    if (required <= 0) {
        throw std::runtime_error("failed to convert Agent EDR identity to UTF-16");
    }
    std::wstring result(static_cast<std::size_t>(required), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(),
                        required);
    return result;
}

std::string local_device_uid() {
    return agent_edr::windows_device_uid();
}

std::string local_boot_uid() { return agent_edr::windows_boot_uid(); }

bool has_injection_finding(const agent_edr::AgentAuditSnapshot& snapshot) {
    for (const auto& finding : snapshot.findings) {
        if (finding.rule_uid == "rule.agent.remote_injection_sequence" &&
            finding.agent_context.tool_call_uid == "controlled-injection-call") {
            return true;
        }
    }
    return false;
}

std::size_t relation_count(const agent_edr::AgentAuditSnapshot& snapshot,
                           std::string_view relation) {
    std::size_t count = 0;
    for (const auto& event : snapshot.events) {
        if (event.relation == relation) {
            ++count;
        }
    }
    return count;
}

void set_environment(std::wstring_view name, std::wstring_view value) {
    if (!SetEnvironmentVariableW(std::wstring(name).c_str(), std::wstring(value).c_str())) {
        throw std::runtime_error("failed to set WorkBuddy proxy test environment");
    }
}

int run_through_workbuddy_proxy(const std::filesystem::path& proxy,
                                const std::filesystem::path& simulator,
                                const std::filesystem::path& target,
                                const std::filesystem::path& marker,
                                const std::filesystem::path& journal,
                                const std::filesystem::path& acknowledgement_directory,
                                std::string_view device_uid, std::string_view boot_uid) {
    set_environment(L"AGENT_EDR_REAL_EXECUTABLE", simulator.wstring());
    set_environment(L"AGENT_EDR_BINDING_JOURNAL", journal.wstring());
    set_environment(L"AGENT_EDR_BINDING_ACK_DIRECTORY",
                    acknowledgement_directory.wstring());
    set_environment(L"AGENT_EDR_DEVICE_UID", wide_from_utf8(device_uid));
    set_environment(L"AGENT_EDR_BOOT_UID", wide_from_utf8(boot_uid));
    set_environment(L"CODEBUDDY_SESSION_ID", L"controlled-session");
    set_environment(L"CODEBUDDY_TOOL_CALL_ID", L"controlled-injection-call");
    set_environment(L"CODEBUDDY_CONVERSATION_REQUEST_ID", L"controlled-request");

    std::vector<std::wstring> owned_arguments{
        quote_argument(proxy.wstring()),
        quote_argument(target.wstring()),
        quote_argument(marker.wstring()),
    };
    std::vector<const wchar_t*> arguments;
    for (const auto& argument : owned_arguments) {
        arguments.push_back(argument.c_str());
    }
    arguments.push_back(nullptr);
    return static_cast<int>(_wspawnv(_P_WAIT, proxy.c_str(), arguments.data()));
}

std::string root_process_uid_for_tool(const agent_edr::AgentAuditSnapshot& snapshot) {
    for (const auto& event : snapshot.events) {
        if (event.relation == "Executes" &&
            event.agent_context.tool_call_uid == "controlled-injection-call") {
            return event.object.uid;
        }
    }
    return {};
}

bool collector_is_complete(const agent_edr::EtwCollectorHealth& health) {
    return health.events_received != 0 && health.events_lost == 0 &&
           health.buffers_lost == 0 && health.parse_failures == 0 && health.last_error == 0;
}

bool smoke_passed(const agent_edr::AgentAuditSnapshot& snapshot,
                  std::string_view root_process_uid, bool external_binding) {
    const auto binding_is_complete =
        !external_binding ||
        (snapshot.binding_journal.bindings_emitted != 0 &&
         snapshot.binding_journal.parse_failures == 0 &&
         snapshot.binding_journal.callback_failures == 0 &&
         snapshot.binding_journal.last_error == 0);
    return has_injection_finding(snapshot) && !root_process_uid.empty() &&
           relation_count(snapshot, "RemoteAllocate") != 0 &&
           relation_count(snapshot, "RemoteWrite") != 0 &&
           relation_count(snapshot, "TransferExecution") != 0 &&
           collector_is_complete(snapshot.collector) &&
           collector_is_complete(snapshot.threat_intelligence) && binding_is_complete;
}

}  // namespace

int wmain(int argument_count, wchar_t* arguments[]) {
    if (argument_count != 4 && argument_count != 5) {
        std::wcerr << L"usage: agent-edr-injection-smoke <simulator.exe> "
                      L"<cooperative-target.exe> <marker-path> [workbuddy-proxy.exe]\n";
        return 2;
    }

    const auto simulator = std::filesystem::absolute(arguments[1]);
    const auto target = std::filesystem::absolute(arguments[2]);
    const auto marker = std::filesystem::absolute(arguments[3]);
    const std::optional<std::filesystem::path> workbuddy_proxy =
        argument_count == 5
            ? std::optional(std::filesystem::absolute(arguments[4]))
            : std::nullopt;
    const auto runtime_directory =
        std::filesystem::temp_directory_path() /
        ("agent-edr-injection-smoke-" + std::to_string(GetCurrentProcessId()));
    const auto binding_journal = runtime_directory / "execution-bindings.jsonl";
    const auto binding_acknowledgements = runtime_directory / "binding-acks";

    try {
        std::filesystem::create_directories(runtime_directory);
        std::filesystem::remove(binding_journal);
        const auto device_uid = local_device_uid();
        const auto boot_uid = local_boot_uid();
        agent_edr::WindowsAgentRuntime runtime({
            device_uid,
            boot_uid,
            binding_journal,
            true,
            workbuddy_proxy.has_value(),
            false,
            binding_acknowledgements,
            true,
        });
        runtime.start();
        std::optional<agent_edr::ExecutionResult> direct_result;
        if (workbuddy_proxy) {
            const auto proxy_exit = run_through_workbuddy_proxy(
                *workbuddy_proxy, simulator, target, marker, binding_journal,
                binding_acknowledgements, device_uid, boot_uid);
            if (proxy_exit != 0) {
                throw std::runtime_error("WorkBuddy proxy returned exit code " +
                                         std::to_string(proxy_exit));
            }
        } else {
            direct_result = runtime.execute({
                agent_edr::AgentContext{
                    "controlled-session",
                    "controlled-turn",
                    "controlled-message",
                    "controlled-injection-call",
                    {},
                    {},
                    {},
                },
                {},
                {},
                quote_argument(simulator.wstring()) + L" " + quote_argument(target.wstring()) +
                    L" " + quote_argument(marker.wstring()),
                std::filesystem::current_path().wstring(),
            });
        }

        agent_edr::AgentAuditSnapshot snapshot;
        for (int attempt = 0; attempt < 750; ++attempt) {
            snapshot = runtime.snapshot();
            if (has_injection_finding(snapshot) ||
                snapshot.threat_intelligence.status ==
                    "running_event_log_capture_delayed") {
                break;
            }
            std::this_thread::sleep_for(20ms);
        }
        runtime.stop();
        snapshot = runtime.snapshot();

        const auto root_process_uid = direct_result ? direct_result->root_process_uid
                                                    : root_process_uid_for_tool(snapshot);
        const auto passed = smoke_passed(snapshot, root_process_uid, workbuddy_proxy.has_value());
        std::cout << "tool_call_uid=controlled-injection-call\n"
                  << "execution_path=" << (workbuddy_proxy ? "workbuddy_proxy" : "in_process")
                  << '\n'
                  << "root_process_uid=" << root_process_uid << '\n'
                  << "remote_allocate_events=" << relation_count(snapshot, "RemoteAllocate") << '\n'
                  << "remote_write_events=" << relation_count(snapshot, "RemoteWrite") << '\n'
                  << "transfer_execution_events=" << relation_count(snapshot, "TransferExecution")
                  << '\n'
                  << "injection_finding=" << (has_injection_finding(snapshot) ? "true" : "false")
                  << '\n'
                  << "process_etw_received=" << snapshot.collector.events_received << '\n'
                  << "process_etw_lost=" << snapshot.collector.events_lost << '\n'
                  << "threat_etw_received=" << snapshot.threat_intelligence.events_received << '\n'
                  << "threat_etw_parse_failures=" << snapshot.threat_intelligence.parse_failures
                  << '\n'
                  << "threat_etw_lost=" << snapshot.threat_intelligence.events_lost << '\n'
                  << "binding_records_read=" << snapshot.binding_journal.records_read << '\n'
                  << "external_bindings=" << snapshot.binding_journal.bindings_emitted << '\n'
                  << "binding_parse_failures=" << snapshot.binding_journal.parse_failures << '\n';
        std::cout << "binding_callback_failures="
                  << snapshot.binding_journal.callback_failures << '\n'
                  << "process_etw_parse_failures=" << snapshot.collector.parse_failures << '\n'
                  << "process_etw_buffers_lost=" << snapshot.collector.buffers_lost << '\n'
                  << "process_etw_last_error=" << snapshot.collector.last_error << '\n'
                  << "process_etw_status=" << snapshot.collector.status << '\n'
                  << "threat_etw_buffers_lost="
                  << snapshot.threat_intelligence.buffers_lost << '\n'
                  << "threat_etw_last_error=" << snapshot.threat_intelligence.last_error << '\n'
                  << "threat_etw_status=" << snapshot.threat_intelligence.status << '\n'
                  << "smoke_passed=" << (passed ? "true" : "false") << '\n';
        return passed ? 0 : 3;
    } catch (const std::exception& error) {
        std::cerr << "injection smoke failed: " << error.what() << '\n';
        return 1;
    }
}
