#define NOMINMAX
#include <Windows.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "agent_edr/integrations/sandbox_ipc_protocol.hpp"
#include "agent_edr/platform/binding_journal.hpp"
#include "agent_edr/platform/sandbox_ipc_bridge.hpp"

namespace {

constexpr std::size_t kMaximumLineBytes = 8 * 1024 * 1024;
constexpr auto kBackendConnectTimeout = std::chrono::seconds(15);

class UniqueHandle {
   public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE handle) : handle_(handle) {}
    ~UniqueHandle() { reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.release()) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] explicit operator bool() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

    void reset(HANDLE handle = nullptr) noexcept {
        if (*this) {
            CloseHandle(handle_);
        }
        handle_ = handle;
    }

    [[nodiscard]] HANDLE release() noexcept {
        const auto handle = handle_;
        handle_ = nullptr;
        return handle;
    }

   private:
    HANDLE handle_{};
};

std::string utf8_from_wide(std::wstring_view value) {
    if (value.empty()) {
        return {};
    }
    const auto size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                          static_cast<int>(value.size()), nullptr, 0, nullptr,
                                          nullptr);
    if (size <= 0) {
        throw std::runtime_error("failed to decode a sandbox relay argument");
    }
    std::string result(static_cast<std::size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), result.data(), size, nullptr,
                            nullptr) != size) {
        throw std::runtime_error("failed to decode a sandbox relay argument");
    }
    return result;
}

std::wstring wide_from_utf8(std::string_view value) {
    if (value.empty()) {
        return {};
    }
    const auto size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                          static_cast<int>(value.size()), nullptr, 0);
    if (size <= 0) {
        throw std::runtime_error("failed to encode a sandbox relay argument");
    }
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), result.data(), size) != size) {
        throw std::runtime_error("failed to encode a sandbox relay argument");
    }
    return result;
}

std::wstring required_environment(const wchar_t* name) {
    const auto size = GetEnvironmentVariableW(name, nullptr, 0);
    if (size == 0) {
        throw std::runtime_error("sandbox relay is missing a required environment variable");
    }
    std::wstring value(size, L'\0');
    const auto written = GetEnvironmentVariableW(name, value.data(), size);
    if (written == 0 || written >= size) {
        throw std::runtime_error("sandbox relay failed to read an environment variable");
    }
    value.resize(written);
    return value;
}

bool safe_pipe_token(std::string_view value) {
    if (value.empty()) {
        return false;
    }
    for (const auto character : value) {
        const auto is_letter = (character >= 'a' && character <= 'z') ||
                               (character >= 'A' && character <= 'Z');
        if (!is_letter && !(character >= '0' && character <= '9') && character != '_' &&
            character != '-') {
            return false;
        }
    }
    return true;
}

std::wstring pipe_path(std::string_view token) {
    if (!safe_pipe_token(token)) {
        throw std::invalid_argument("sandbox relay received an unsafe IPC address");
    }
    return L"\\\\.\\pipe\\" + wide_from_utf8(token);
}

std::wstring quote_argument(std::wstring_view argument) {
    if (argument.empty()) {
        return L"\"\"";
    }
    if (argument.find_first_of(L" \t\"") == std::wstring_view::npos) {
        return std::wstring(argument);
    }
    std::wstring quoted(1, L'\"');
    std::size_t backslashes = 0;
    for (const auto character : argument) {
        if (character == L'\\') {
            ++backslashes;
            continue;
        }
        if (character == L'\"') {
            quoted.append(backslashes * 2 + 1, L'\\');
            quoted.push_back(L'\"');
        } else {
            quoted.append(backslashes, L'\\');
            quoted.push_back(character);
        }
        backslashes = 0;
    }
    quoted.append(backslashes * 2, L'\\');
    quoted.push_back(L'\"');
    return quoted;
}

std::uint64_t unix_time_ms() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

bool trace_enabled() {
    return GetEnvironmentVariableW(L"AGENT_EDR_SANDBOX_RELAY_TRACE", nullptr, 0) != 0;
}

void trace(std::string_view direction, std::string_view stage, std::size_t bytes) {
    if (trace_enabled()) {
        std::cerr << "Agent EDR relay " << direction << ' ' << stage << " bytes=" << bytes
                  << '\n';
    }
}

void write_file_all(HANDLE destination, std::string_view bytes) {
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        DWORD written = 0;
        const auto remaining = bytes.size() - offset;
        const auto chunk = static_cast<DWORD>(
            (std::min)(remaining, static_cast<std::size_t>(MAXDWORD)));
        if (!WriteFile(destination, bytes.data() + offset, chunk, &written, nullptr) ||
            written == 0) {
            throw std::runtime_error("sandbox relay failed to write a pipe message");
        }
        offset += written;
    }
}

DWORD wait_for_overlapped(HANDLE handle, OVERLAPPED& operation) {
    const auto wait = WaitForSingleObject(operation.hEvent, INFINITE);
    if (wait != WAIT_OBJECT_0) {
        throw std::runtime_error("sandbox relay failed while waiting for pipe I/O");
    }
    DWORD transferred = 0;
    if (!GetOverlappedResult(handle, &operation, &transferred, FALSE)) {
        const auto error = GetLastError();
        if (error == ERROR_MORE_DATA) {
            return transferred;
        }
        if (error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED ||
            error == ERROR_OPERATION_ABORTED) {
            return 0;
        }
        throw std::runtime_error("sandbox relay overlapped pipe I/O failed");
    }
    return transferred;
}

DWORD read_pipe(HANDLE source, char* buffer, DWORD size) {
    UniqueHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!event) {
        throw std::runtime_error("sandbox relay failed to create a pipe read event");
    }
    OVERLAPPED operation{};
    operation.hEvent = event.get();
    DWORD read = 0;
    if (ReadFile(source, buffer, size, &read, &operation)) {
        return read;
    }
    const auto error = GetLastError();
    if (error == ERROR_IO_PENDING) {
        return wait_for_overlapped(source, operation);
    }
    if (error == ERROR_MORE_DATA) {
        return read;
    }
    if (error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED ||
        error == ERROR_OPERATION_ABORTED) {
        return 0;
    }
    throw std::runtime_error("sandbox relay failed to read a pipe message");
}

void write_pipe_all(HANDLE destination, std::string_view bytes) {
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        UniqueHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!event) {
            throw std::runtime_error("sandbox relay failed to create a pipe write event");
        }
        OVERLAPPED operation{};
        operation.hEvent = event.get();
        const auto remaining = bytes.size() - offset;
        const auto chunk = static_cast<DWORD>(
            (std::min)(remaining, static_cast<std::size_t>(MAXDWORD)));
        DWORD written = 0;
        if (!WriteFile(destination, bytes.data() + offset, chunk, &written, &operation)) {
            const auto error = GetLastError();
            if (error != ERROR_IO_PENDING) {
                throw std::runtime_error("sandbox relay failed to write a pipe message");
            }
            written = wait_for_overlapped(destination, operation);
        }
        if (written == 0) {
            throw std::runtime_error("sandbox relay pipe closed during a write");
        }
        offset += written;
    }
}

void append_binding(const std::filesystem::path& path, const agent_edr::RawEvent& binding) {
    std::filesystem::create_directories(path.parent_path());
    const UniqueHandle file(CreateFileW(path.c_str(), FILE_APPEND_DATA,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                                        FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) {
        throw std::runtime_error("sandbox relay failed to open the Binding journal");
    }
    auto record = agent_edr::serialize_execution_binding(binding);
    record.push_back('\n');
    write_file_all(file.get(), record);
    if (!FlushFileBuffers(file.get())) {
        throw std::runtime_error("sandbox relay failed to flush the Binding journal");
    }
}

template <typename Observer>
void forward_json_lines(HANDLE source, HANDLE destination, std::string_view direction,
                        Observer observe) {
    std::array<char, 64 * 1024> buffer{};
    std::string pending;
    for (;;) {
        const auto read = read_pipe(source, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (read == 0) {
            break;
        }
        trace(direction, "read", read);
        pending.append(buffer.data(), read);
        if (pending.size() > kMaximumLineBytes && pending.find('\n') == std::string::npos) {
            throw std::runtime_error("sandbox relay JSONL message exceeds 8 MiB");
        }
        for (;;) {
            const auto newline = pending.find('\n');
            if (newline == std::string::npos) {
                break;
            }
            const auto line = pending.substr(0, newline);
            // Observation happens before forwarding. A malformed attribution
            // message or failed durable Binding closes this relay session.
            observe(line, unix_time_ms());
            write_pipe_all(destination, std::string_view(pending).substr(0, newline + 1));
            trace(direction, "wrote-line", newline + 1);
            pending.erase(0, newline + 1);
        }
    }
    if (!pending.empty()) {
        write_pipe_all(destination, pending);
    }
}

struct ChildProcess {
    UniqueHandle process;
    UniqueHandle thread;
    UniqueHandle job;
};

ChildProcess launch_backend(const std::filesystem::path& executable,
                            const std::vector<std::wstring>& arguments) {
    std::wstring command = quote_argument(executable.wstring());
    for (const auto& argument : arguments) {
        command.push_back(L' ');
        command.append(quote_argument(argument));
    }
    command.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION information{};
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
                        CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr, &startup, &information)) {
        throw std::runtime_error("sandbox relay failed to launch the real sandbox CLI");
    }

    ChildProcess child{UniqueHandle(information.hProcess), UniqueHandle(information.hThread),
                       UniqueHandle(CreateJobObjectW(nullptr, nullptr))};
    if (!child.job) {
        throw std::runtime_error("sandbox relay failed to create its child-process job");
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(child.job.get(), JobObjectExtendedLimitInformation, &limits,
                                 sizeof(limits)) ||
        !AssignProcessToJobObject(child.job.get(), child.process.get())) {
        TerminateProcess(child.process.get(), ERROR_PROCESS_ABORTED);
        throw std::runtime_error("sandbox relay failed to contain the real sandbox CLI");
    }
    return child;
}

UniqueHandle connect_backend(const std::wstring& path, HANDLE process) {
    const auto deadline = std::chrono::steady_clock::now() + kBackendConnectTimeout;
    while (std::chrono::steady_clock::now() < deadline) {
        UniqueHandle pipe(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                      OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr));
        if (pipe) {
            return pipe;
        }
        if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0) {
            throw std::runtime_error("real sandbox CLI exited before opening its IPC pipe");
        }
        const auto error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY) {
            throw std::runtime_error("sandbox relay could not connect to the backend IPC pipe");
        }
        if (error == ERROR_PIPE_BUSY) {
            (void)WaitNamedPipeW(path.c_str(), 100);
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    }
    throw std::runtime_error("sandbox relay timed out connecting to the backend IPC pipe");
}

void accept_frontend(HANDLE pipe) {
    UniqueHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!event) {
        throw std::runtime_error("sandbox relay failed to create a pipe connection event");
    }
    OVERLAPPED operation{};
    operation.hEvent = event.get();
    if (ConnectNamedPipe(pipe, &operation)) {
        return;
    }
    const auto error = GetLastError();
    if (error == ERROR_PIPE_CONNECTED) {
        return;
    }
    if (error != ERROR_IO_PENDING) {
        throw std::runtime_error("sandbox relay failed to accept the WorkBuddy IPC client");
    }
    if (WaitForSingleObject(event.get(), INFINITE) != WAIT_OBJECT_0) {
        throw std::runtime_error("sandbox relay failed while waiting for the IPC client");
    }
    DWORD transferred = 0;
    if (!GetOverlappedResult(pipe, &operation, &transferred, FALSE)) {
        throw std::runtime_error("sandbox relay failed to accept the WorkBuddy IPC client");
    }
}

int run(int argument_count, wchar_t* arguments[]) {
    int config_index = -1;
    for (int index = 1; index + 1 < argument_count; ++index) {
        if (std::wstring_view(arguments[index]) == L"--config") {
            if (config_index != -1) {
                throw std::invalid_argument("sandbox relay received duplicate --config options");
            }
            config_index = index + 1;
        }
    }
    if (config_index == -1) {
        throw std::invalid_argument("sandbox relay requires --config JSON");
    }

    const auto real_executable =
        std::filesystem::path(required_environment(L"AGENT_EDR_REAL_SANDBOX_CLI_PATH"));
    const auto journal =
        std::filesystem::path(required_environment(L"AGENT_EDR_BINDING_JOURNAL"));
    const auto device = utf8_from_wide(required_environment(L"AGENT_EDR_DEVICE_UID"));
    const auto boot = utf8_from_wide(required_environment(L"AGENT_EDR_BOOT_UID"));
    if (!std::filesystem::is_regular_file(real_executable)) {
        throw std::runtime_error("real sandbox CLI path does not name a file");
    }

    const auto backend_token = "AgentEDR_backend_" + std::to_string(GetCurrentProcessId());
    const auto rewrite = agent_edr::rewrite_sandbox_cli_ipc_address(
        utf8_from_wide(arguments[config_index]), backend_token);
    const auto frontend_path = pipe_path(rewrite.original_ipc_address);
    const auto backend_path = pipe_path(backend_token);

    UniqueHandle frontend(CreateNamedPipeW(
        frontend_path.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
        64 * 1024, 64 * 1024, 0, nullptr));
    if (!frontend) {
        throw std::runtime_error("sandbox relay failed to create the frontend IPC pipe");
    }

    std::vector<std::wstring> backend_arguments;
    backend_arguments.reserve(static_cast<std::size_t>(argument_count - 1));
    for (int index = 1; index < argument_count; ++index) {
        backend_arguments.emplace_back(
            index == config_index ? wide_from_utf8(rewrite.rewritten_json) : arguments[index]);
    }
    auto child = launch_backend(real_executable, backend_arguments);
    auto backend = connect_backend(backend_path, child.process.get());

    accept_frontend(frontend.get());

    agent_edr::SandboxIpcAttributionBridge bridge({device, boot},
                                                  [&](const agent_edr::RawEvent& binding) {
                                                      append_binding(journal, binding);
                                                  });
    std::exception_ptr client_failure;
    std::exception_ptr server_failure;
    std::thread client_to_server([&] {
        try {
            forward_json_lines(frontend.get(), backend.get(),
                               "client-to-server",
                               [&](std::string_view line, std::uint64_t time_ms) {
                                   bridge.observe_client_message(line, time_ms);
                               });
        } catch (...) {
            client_failure = std::current_exception();
        }
        CancelIoEx(backend.get(), nullptr);
    });
    std::thread server_to_client([&] {
        try {
            forward_json_lines(backend.get(), frontend.get(),
                               "server-to-client",
                               [&](std::string_view line, std::uint64_t time_ms) {
                                   bridge.observe_server_message(line, time_ms);
                               });
        } catch (...) {
            server_failure = std::current_exception();
        }
        CancelIoEx(frontend.get(), nullptr);
    });
    client_to_server.join();
    server_to_client.join();
    if (client_failure) {
        std::rethrow_exception(client_failure);
    }
    if (server_failure) {
        std::rethrow_exception(server_failure);
    }
    return 0;
}

}  // namespace

int wmain(int argument_count, wchar_t* arguments[]) {
    try {
        return run(argument_count, arguments);
    } catch (const std::exception& error) {
        std::cerr << "Agent EDR sandbox relay failed: " << error.what() << '\n';
        return 70;
    }
}
