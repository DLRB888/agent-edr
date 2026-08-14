#define NOMINMAX
#include <Windows.h>

#include <array>
#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>

#include "agent_edr/integrations/sandbox_ipc_protocol.hpp"
#include "agent_edr/platform/binding_journal.hpp"

using namespace std::chrono_literals;

namespace {

class UniqueHandle {
   public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE handle) : handle_(handle) {}
    ~UniqueHandle() {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.handle_) {
        other.handle_ = nullptr;
    }
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] explicit operator bool() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

    void reset() noexcept {
        if (*this) {
            CloseHandle(handle_);
        }
        handle_ = nullptr;
    }

   private:
    HANDLE handle_{};
};

class ChildProcess {
   public:
    ChildProcess(const std::filesystem::path& executable, std::wstring command_line) {
        command_line.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        if (!CreateProcessW(executable.c_str(), command_line.data(), nullptr, nullptr, FALSE,
                            CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr, &startup,
                            &information_)) {
            throw std::runtime_error("relay test could not start the relay");
        }
    }

    ~ChildProcess() {
        if (information_.hProcess != nullptr) {
            if (WaitForSingleObject(information_.hProcess, 0) != WAIT_OBJECT_0) {
                TerminateProcess(information_.hProcess, ERROR_PROCESS_ABORTED);
                WaitForSingleObject(information_.hProcess, 5'000);
            }
            CloseHandle(information_.hProcess);
        }
        if (information_.hThread != nullptr) {
            CloseHandle(information_.hThread);
        }
    }

    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;

    [[nodiscard]] HANDLE process() const noexcept { return information_.hProcess; }

   private:
    PROCESS_INFORMATION information_{};
};

std::wstring quote_argument(std::wstring_view argument) {
    std::wstring quoted(1, L'\"');
    std::size_t backslashes = 0;
    for (const auto character : argument) {
        if (character == L'\\') {
            ++backslashes;
        } else {
            quoted.append(backslashes * (character == L'\"' ? 2 : 1), L'\\');
            if (character == L'\"') {
                quoted.push_back(L'\\');
            }
            quoted.push_back(character);
            backslashes = 0;
        }
    }
    quoted.append(backslashes * 2, L'\\');
    quoted.push_back(L'\"');
    return quoted;
}

void set_environment(const wchar_t* name, const std::wstring& value) {
    if (!SetEnvironmentVariableW(name, value.c_str())) {
        throw std::runtime_error("relay test could not set its environment");
    }
}

UniqueHandle connect_pipe(const std::wstring& path) {
    for (int attempt = 0; attempt < 300; ++attempt) {
        UniqueHandle pipe(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (pipe) {
            return pipe;
        }
        std::this_thread::sleep_for(10ms);
    }
    throw std::runtime_error("relay test could not connect to the frontend pipe");
}

void write_line(HANDLE pipe, std::string line) {
    line.push_back('\n');
    DWORD written = 0;
    if (!WriteFile(pipe, line.data(), static_cast<DWORD>(line.size()), &written, nullptr) ||
        written != line.size()) {
        throw std::runtime_error("relay test could not write a request");
    }
}

std::string read_line(HANDLE pipe) {
    std::array<char, 4 * 1024> buffer{};
    std::string line;
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(pipe, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr) ||
            read == 0) {
            throw std::runtime_error("relay test could not read a response");
        }
        line.append(buffer.data(), read);
        const auto newline = line.find('\n');
        if (newline != std::string::npos) {
            line.resize(newline);
            return line;
        }
    }
}

agent_edr::RawEvent wait_for_binding(const std::filesystem::path& journal) {
    for (int attempt = 0; attempt < 500; ++attempt) {
        std::ifstream input(journal, std::ios::binary);
        std::string record;
        if (input && std::getline(input, record)) {
            const auto binding = agent_edr::parse_execution_binding(record);
            if (binding) {
                return *binding;
            }
        }
        std::this_thread::sleep_for(10ms);
    }
    throw std::runtime_error("relay test did not receive a durable Binding");
}

void run_test(const std::filesystem::path& relay, const std::filesystem::path& backend,
              const std::filesystem::path& directory) {
    std::filesystem::create_directories(directory);
    const auto suffix = std::to_wstring(GetCurrentProcessId());
    const auto token = L"AgentEDRRelayTest_" + suffix;
    const auto journal = directory / (L"sandbox-relay-" + suffix + L".jsonl");
    std::filesystem::remove(journal);
    set_environment(L"AGENT_EDR_REAL_SANDBOX_CLI_PATH", backend.wstring());
    set_environment(L"AGENT_EDR_BINDING_JOURNAL", journal.wstring());
    set_environment(L"AGENT_EDR_DEVICE_UID", L"host-relay-test");
    set_environment(L"AGENT_EDR_BOOT_UID", L"boot-relay-test");

    const auto config = L"{\"extraPath\":[],\"enableGlobalProjection\":false,"
                        L"\"ipcAddress\":\"" +
                        token + L"\"}";
    const auto command = quote_argument(relay.wstring()) + L" --config " +
                         quote_argument(config) + L" --gc_retain_sec 60";
    ChildProcess process(relay, command);
    auto pipe = connect_pipe(L"\\\\.\\pipe\\" + token);

    std::string ping = "{\"sessionId\":\"\",\"messageId\":\"ping-test\","
                       "\"command\":\"Ping\",\"data\":{\"padding\":\"";
    ping.append(70'000, 'x');
    ping.append("\"}}");
    write_line(pipe.get(), std::move(ping));
    assert(read_line(pipe.get()).find("\"data\":\"alive\"") != std::string::npos);

    write_line(pipe.get(),
               "{\"sessionId\":\"relay-test-session\",\"messageId\":\"run-test\","
               "\"command\":\"RunExecutable\",\"data\":{\"env\":{"
               "\"CODEBUDDY_SESSION_ID\":\"relay-test-session\","
               "\"CODEBUDDY_TOOL_CALL_ID\":\"relay-test-call\","
               "\"SECRET_TOKEN\":\"must-not-be-retained\"}}}");
    const auto response = agent_edr::parse_sandbox_ipc_message(read_line(pipe.get()));
    assert(response.has_value());
    assert(response->success);
    assert(response->pid != 0);

    const auto binding = wait_for_binding(journal);
    assert(binding.agent_context.tool_call_uid == "relay-test-call");
    assert(binding.object_process.pid == response->pid);
    assert(binding.object_process.start_time_ms != 0);
    assert(binding.object_process.image.find("agent-edr-sandbox-backend-test-helper.exe") !=
           std::string::npos);
    pipe.reset();
    assert(WaitForSingleObject(process.process(), 5'000) == WAIT_OBJECT_0);
}

}  // namespace

int wmain(int argument_count, wchar_t* arguments[]) {
    if (argument_count != 4) {
        return 2;
    }
    try {
        run_test(arguments[1], arguments[2], arguments[3]);
        return 0;
    } catch (...) {
        return 1;
    }
}
