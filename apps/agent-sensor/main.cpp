#include "agent_edr/platform/windows_agent_runtime.hpp"
#include "agent_edr/platform/windows_identity.hpp"

#define NOMINMAX
#include <Windows.h>

#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

using namespace std::chrono_literals;

namespace {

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

std::wstring command_line_from_arguments(int count, wchar_t* arguments[]) {
    std::wstring command_line;
    for (int index = 1; index < count; ++index) {
        if (!command_line.empty()) {
            command_line.push_back(L' ');
        }
        command_line += quote_argument(arguments[index]);
    }
    return command_line;
}

std::string utf8_from_wide(std::wstring_view value) {
    if (value.empty()) {
        return {};
    }
    const auto required = WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        throw std::runtime_error("failed to encode computer name as UTF-8");
    }
    std::string result(static_cast<std::size_t>(required), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(),
                        required, nullptr, nullptr);
    return result;
}

std::string local_device_uid() {
    return agent_edr::windows_device_uid();
}

std::string local_boot_uid() { return agent_edr::windows_boot_uid(); }

}  // namespace

int wmain(int argument_count, wchar_t* arguments[]) {
    if (argument_count < 2) {
        std::wcerr << L"usage: agent-edr-agent <program> [arguments...]\n";
        return 2;
    }

    const auto runtime_directory = std::filesystem::temp_directory_path() / "agent-edr-runtime";
    agent_edr::WindowsAgentRuntime runtime({
        local_device_uid(),
        local_boot_uid(),
        runtime_directory / "execution-bindings.jsonl",
    });

    try {
        runtime.start();
        const auto result = runtime.execute({
            agent_edr::AgentContext{
                "manual-session",
                "manual-turn",
                "manual-message",
                "manual-tool-call",
                {},
                {},
                {},
            },
            {},
            {},
            command_line_from_arguments(argument_count, arguments),
            std::filesystem::current_path().wstring(),
        });

        bool process_start_observed = false;
        for (int attempt = 0; attempt < 100 && !process_start_observed; ++attempt) {
            const auto snapshot = runtime.snapshot();
            for (const auto& event : snapshot.events) {
                if (event.relation == "ProcessCreate" &&
                    event.object.uid == result.root_process_uid) {
                    process_start_observed = true;
                    break;
                }
            }
            std::this_thread::sleep_for(20ms);
        }

        runtime.stop();
        const auto snapshot = runtime.snapshot();
        std::cout << "tool_call_uid=manual-tool-call\n"
                  << "root_process_uid=" << result.root_process_uid << '\n'
                  << "pid=" << result.pid << '\n'
                  << "process_start_observed=" << (process_start_observed ? "true" : "false")
                  << '\n'
                  << "etw_events_received=" << snapshot.collector.events_received << '\n'
                  << "etw_parse_failures=" << snapshot.collector.parse_failures << '\n'
                  << "etw_events_lost=" << snapshot.collector.events_lost << '\n'
                  << "etw_buffers_lost=" << snapshot.collector.buffers_lost << '\n';
        return process_start_observed ? 0 : 3;
    } catch (const std::exception& error) {
        std::cerr << "agent runtime failed: " << error.what() << '\n';
        return 1;
    }
}
