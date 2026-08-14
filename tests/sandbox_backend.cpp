#define NOMINMAX
#include <Windows.h>

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

#include "agent_edr/integrations/sandbox_ipc_protocol.hpp"

namespace {

class UniqueHandle {
   public:
    explicit UniqueHandle(HANDLE handle) : handle_(handle) {}
    ~UniqueHandle() {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] explicit operator bool() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

   private:
    HANDLE handle_{};
};

std::string utf8_from_wide(std::wstring_view value) {
    const auto size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                          static_cast<int>(value.size()), nullptr, 0, nullptr,
                                          nullptr);
    if (size <= 0) {
        throw std::runtime_error("test backend could not decode its config");
    }
    std::string result(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                        static_cast<int>(value.size()), result.data(), size, nullptr, nullptr);
    return result;
}

std::wstring wide_from_utf8(std::string_view value) {
    const auto size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                          static_cast<int>(value.size()), nullptr, 0);
    if (size <= 0) {
        throw std::runtime_error("test backend could not encode its pipe name");
    }
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                        static_cast<int>(value.size()), result.data(), size);
    return result;
}

void write_all(HANDLE pipe, std::string_view bytes) {
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        DWORD written = 0;
        if (!WriteFile(pipe, bytes.data() + offset,
                       static_cast<DWORD>(bytes.size() - offset), &written, nullptr) ||
            written == 0) {
            throw std::runtime_error("test backend could not write a response");
        }
        offset += written;
    }
}

bool read_line(HANDLE pipe, std::string& pending, std::string& line) {
    std::array<char, 64 * 1024> buffer{};
    for (;;) {
        const auto newline = pending.find('\n');
        if (newline != std::string::npos) {
            line = pending.substr(0, newline);
            pending.erase(0, newline + 1);
            return true;
        }
        DWORD read = 0;
        if (!ReadFile(pipe, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr) ||
            read == 0) {
            return false;
        }
        pending.append(buffer.data(), read);
    }
}

int run(int argument_count, wchar_t* arguments[]) {
    int config_index = -1;
    for (int index = 1; index + 1 < argument_count; ++index) {
        if (std::wstring_view(arguments[index]) == L"--config") {
            config_index = index + 1;
            break;
        }
    }
    if (config_index == -1) {
        return 2;
    }
    const auto config = agent_edr::rewrite_sandbox_cli_ipc_address(
        utf8_from_wide(arguments[config_index]), "unused_test_backend");
    const auto path = L"\\\\.\\pipe\\" + wide_from_utf8(config.original_ipc_address);
    const UniqueHandle pipe(CreateNamedPipeW(
        path.c_str(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1,
        128 * 1024, 128 * 1024, 0, nullptr));
    if (!pipe) {
        return 3;
    }
    if (!ConnectNamedPipe(pipe.get(), nullptr) && GetLastError() != ERROR_PIPE_CONNECTED) {
        return 4;
    }

    std::string pending;
    std::string line;
    while (read_line(pipe.get(), pending, line)) {
        const auto message = agent_edr::parse_sandbox_ipc_message(line);
        if (!message) {
            write_all(pipe.get(),
                      "{\"sessionId\":\"\",\"messageId\":\"ping-test\","
                      "\"command\":\"Ping\",\"data\":\"alive\",\"success\":true}\n");
            continue;
        }
        const auto response =
            "{\"sessionId\":\"relay-test-session\","
            "\"messageId\":\"run-test\",\"command\":\"RunExecutable\","
            "\"data\":{\"processId\":\"fake-process\",\"pid\":" +
            std::to_string(GetCurrentProcessId()) + "},\"success\":true}\n";
        write_all(pipe.get(), response);
    }
    return 0;
}

}  // namespace

int wmain(int argument_count, wchar_t* arguments[]) {
    try {
        return run(argument_count, arguments);
    } catch (...) {
        return 70;
    }
}
