#include "agent_edr/integrations/workbuddy_context.hpp"
#include "agent_edr/platform/execution_broker.hpp"
#include "agent_edr/platform/windows_identity.hpp"

#define NOMINMAX
#include <Windows.h>
#include <process.h>

#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

constexpr std::wstring_view kRealExecutableVariable = L"AGENT_EDR_REAL_EXECUTABLE";
constexpr std::wstring_view kJournalVariable = L"AGENT_EDR_BINDING_JOURNAL";
constexpr std::wstring_view kAcknowledgementDirectoryVariable =
    L"AGENT_EDR_BINDING_ACK_DIRECTORY";
constexpr std::wstring_view kDeviceVariable = L"AGENT_EDR_DEVICE_UID";
constexpr std::wstring_view kBootVariable = L"AGENT_EDR_BOOT_UID";

std::optional<std::wstring> environment_value(std::wstring_view name) {
    const auto required = GetEnvironmentVariableW(std::wstring(name).c_str(), nullptr, 0);
    if (required == 0) {
        return std::nullopt;
    }
    std::wstring value(required, L'\0');
    const auto written =
        GetEnvironmentVariableW(std::wstring(name).c_str(), value.data(), required);
    if (written == 0 || written >= required) {
        throw std::runtime_error("failed to read an Agent EDR environment variable");
    }
    value.resize(written);
    return value;
}

std::string utf8_from_wide(std::wstring_view value) {
    if (value.empty()) {
        return {};
    }
    const auto required = WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        throw std::runtime_error("failed to convert UTF-16 environment text to UTF-8");
    }
    std::string result(static_cast<std::size_t>(required), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(),
                        required, nullptr, nullptr);
    return result;
}

std::optional<std::string> utf8_environment_value(std::wstring_view name) {
    const auto value = environment_value(name);
    return value ? std::optional(utf8_from_wide(*value)) : std::nullopt;
}

std::wstring quote_argument(std::wstring_view argument) {
    if (argument.find_first_of(L" \t\"") == std::wstring_view::npos) {
        return std::wstring(argument);
    }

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

std::wstring real_command_line(std::wstring_view executable, int count, wchar_t* arguments[]) {
    std::wstring command_line = quote_argument(executable);
    for (int index = 1; index < count; ++index) {
        command_line.push_back(L' ');
        command_line += quote_argument(arguments[index]);
    }
    return command_line;
}

bool equals_ignoring_case(std::wstring_view left, std::wstring_view right) {
    return CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

// WorkBuddy runs this exact command while discovering PowerShell. There is no
// Tool Call at that moment, so it is allowed through without inventing Agent
// context. Every other context-free command is rejected.
bool is_powershell_version_probe(int count, wchar_t* arguments[]) {
    if (count < 3 ||
        !equals_ignoring_case(arguments[count - 2], L"-Command") ||
        std::wstring_view(arguments[count - 1]) != L"$PSVersionTable.PSVersion.ToString()") {
        return false;
    }

    for (int index = 1; index < count - 2; ++index) {
        const std::wstring_view argument(arguments[index]);
        if (equals_ignoring_case(argument, L"-NoProfile") ||
            equals_ignoring_case(argument, L"-NonInteractive")) {
            continue;
        }
        if (equals_ignoring_case(argument, L"-WindowStyle") && index + 1 < count - 2 &&
            equals_ignoring_case(arguments[index + 1], L"Hidden")) {
            ++index;
            continue;
        }
        return false;
    }
    return true;
}

int run_unattributed_probe(const std::wstring& executable, int count, wchar_t* arguments[]) {
    std::vector<const wchar_t*> child_arguments;
    child_arguments.reserve(static_cast<std::size_t>(count) + 1);
    child_arguments.push_back(executable.c_str());
    for (int index = 1; index < count; ++index) {
        child_arguments.push_back(arguments[index]);
    }
    child_arguments.push_back(nullptr);

    const auto result = _wspawnv(_P_WAIT, executable.c_str(), child_arguments.data());
    if (result == -1) {
        std::cerr << "Agent EDR proxy failed to run the PowerShell discovery probe: errno="
                  << errno << '\n';
        return 71;
    }
    return static_cast<int>(result);
}

std::string local_device_uid() {
    if (const auto configured = utf8_environment_value(kDeviceVariable)) {
        return *configured;
    }
    return agent_edr::windows_device_uid();
}

std::string local_boot_uid() {
    if (const auto configured = utf8_environment_value(kBootVariable)) {
        return *configured;
    }
    return agent_edr::windows_boot_uid();
}

std::filesystem::path binding_journal() {
    if (const auto configured = environment_value(kJournalVariable)) {
        return *configured;
    }
    if (const auto local_app_data = environment_value(L"LOCALAPPDATA")) {
        return std::filesystem::path(*local_app_data) / "AgentEDR" / "execution-bindings.jsonl";
    }
    return std::filesystem::temp_directory_path() / "agent-edr-runtime" /
           "execution-bindings.jsonl";
}

std::optional<std::filesystem::path> binding_acknowledgement_directory() {
    const auto configured = environment_value(kAcknowledgementDirectoryVariable);
    return configured && !configured->empty()
               ? std::optional(std::filesystem::path(*configured))
               : std::nullopt;
}

void wait_for_binding_acknowledgement(const std::filesystem::path& directory,
                                      const agent_edr::RawEvent& binding) {
    const auto acknowledgement =
        directory / (binding.agent_context.execution_uid + ".ack");
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
        std::ifstream input(acknowledgement, std::ios::binary);
        if (input) {
            const std::string acknowledged_event(std::istreambuf_iterator<char>(input), {});
            if (acknowledged_event == binding.event_uid) {
                input.close();
                std::error_code ignored;
                std::filesystem::remove(acknowledgement, ignored);
                return;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    throw std::runtime_error(
        "timed out waiting for the privileged sensor to acknowledge the Binding");
}

std::filesystem::path current_executable() {
    std::wstring path(32'768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (length == 0 || length == path.size()) {
        throw std::runtime_error("failed to resolve the Agent EDR proxy path");
    }
    path.resize(length);
    return path;
}

agent_edr::EnvironmentMap workbuddy_environment() {
    agent_edr::EnvironmentMap environment;
    for (const auto name : {agent_edr::workbuddy_session_variable(),
                            agent_edr::workbuddy_tool_call_variable(),
                            agent_edr::workbuddy_conversation_request_variable()}) {
        const auto wide_name = std::wstring(name.begin(), name.end());
        if (const auto value = utf8_environment_value(wide_name)) {
            environment.emplace(name, *value);
        }
    }
    return environment;
}

}  // namespace

int wmain(int argument_count, wchar_t* arguments[]) {
    try {
        const auto real_executable = environment_value(kRealExecutableVariable);
        if (!real_executable || real_executable->empty()) {
            std::cerr << "Agent EDR proxy requires AGENT_EDR_REAL_EXECUTABLE\n";
            return 64;
        }
        if (std::filesystem::equivalent(std::filesystem::path(*real_executable),
                                        current_executable())) {
            std::cerr << "Agent EDR proxy rejected AGENT_EDR_REAL_EXECUTABLE because it points "
                         "back to the proxy\n";
            return 64;
        }

        const auto environment = workbuddy_environment();
        const bool has_session = environment.contains(std::string(
            agent_edr::workbuddy_session_variable()));
        const bool has_tool_call = environment.contains(std::string(
            agent_edr::workbuddy_tool_call_variable()));
        if (!has_session || !has_tool_call) {
            if (is_powershell_version_probe(argument_count, arguments)) {
                return run_unattributed_probe(*real_executable, argument_count, arguments);
            }
            std::cerr << "Agent EDR proxy rejected a command without WorkBuddy Session and Tool "
                         "Call identifiers\n";
            return 78;
        }

        const auto context = agent_edr::workbuddy_context_from_environment(environment);
        const auto store =
            std::make_shared<agent_edr::FileBindingStore>(binding_journal());
        agent_edr::ExecutionBroker broker(store);
        const auto acknowledgement_directory = binding_acknowledgement_directory();
        const auto result = broker.execute(
            {
                context,
                local_device_uid(),
                local_boot_uid(),
                real_command_line(*real_executable, argument_count, arguments),
                std::filesystem::current_path().wstring(),
                true,
                true,
            },
            [&](const agent_edr::RawEvent& binding) {
                if (acknowledgement_directory) {
                    wait_for_binding_acknowledgement(*acknowledgement_directory, binding);
                }
            });
        return result.process_exited ? static_cast<int>(result.exit_code) : 70;
    } catch (const agent_edr::ExecutionError& error) {
        std::cerr << "Agent EDR proxy failed at " << agent_edr::execution_stage_name(error.stage())
                  << ": " << error.what() << " (Windows error " << error.native_error() << ")\n";
        return 70;
    } catch (const std::exception& error) {
        std::cerr << "Agent EDR proxy failed: " << error.what() << '\n';
        return 70;
    }
}
