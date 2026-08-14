#define NOMINMAX
// clang-format off: TlHelp32.h requires Windows.h type definitions first.
#include <Windows.h>
#include <TlHelp32.h>
// clang-format on

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

class UniqueHandle {
   public:
    explicit UniqueHandle(HANDLE handle = nullptr) : handle_(handle) {}
    ~UniqueHandle() {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    [[nodiscard]] HANDLE get() const { return handle_; }
    [[nodiscard]] explicit operator bool() const {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

   private:
    HANDLE handle_;
};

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

std::wstring module_file_name(HMODULE module) {
    std::wstring path(32'768, L'\0');
    const auto length = GetModuleFileNameW(module, path.data(), static_cast<DWORD>(path.size()));
    if (length == 0 || length == path.size()) {
        throw std::runtime_error("GetModuleFileNameW failed");
    }
    path.resize(length);
    return std::filesystem::path(path).filename().wstring();
}

std::uintptr_t remote_module_base(DWORD process_id, std::wstring_view module_name) {
    for (int attempt = 0; attempt < 20; ++attempt) {
        const UniqueHandle snapshot(
            CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, process_id));
        if (!snapshot) {
            if (GetLastError() == ERROR_BAD_LENGTH) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                continue;
            }
            throw std::runtime_error("CreateToolhelp32Snapshot failed");
        }

        MODULEENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (Module32FirstW(snapshot.get(), &entry)) {
            do {
                if (_wcsicmp(entry.szModule, std::wstring(module_name).c_str()) == 0) {
                    return reinterpret_cast<std::uintptr_t>(entry.modBaseAddr);
                }
            } while (Module32NextW(snapshot.get(), &entry));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    throw std::runtime_error("remote system module was not found");
}

PAPCFUNC remote_sleep_address(DWORD process_id) {
    const auto local_sleep = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Sleep");
    if (local_sleep == nullptr) {
        throw std::runtime_error("GetProcAddress(Sleep) failed");
    }

    HMODULE local_module = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(local_sleep), &local_module)) {
        throw std::runtime_error("GetModuleHandleExW for Sleep failed");
    }
    const auto relative_address = reinterpret_cast<std::uintptr_t>(local_sleep) -
                                  reinterpret_cast<std::uintptr_t>(local_module);
    return reinterpret_cast<PAPCFUNC>(
        remote_module_base(process_id, module_file_name(local_module)) + relative_address);
}

int run_simulation(const std::filesystem::path& target, const std::filesystem::path& marker) {
    std::error_code remove_error;
    std::filesystem::remove(marker, remove_error);
    const auto ready_marker = marker.wstring() + L".ready";
    std::filesystem::remove(ready_marker, remove_error);

    auto command_line = quote_argument(target.wstring()) + L" " + quote_argument(ready_marker) +
                        L" " + quote_argument(marker.wstring());
    std::vector<wchar_t> mutable_command(command_line.begin(), command_line.end());
    mutable_command.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process_information{};
    if (!CreateProcessW(nullptr, mutable_command.data(), nullptr, nullptr, FALSE,
                        CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr, &startup,
                        &process_information)) {
        throw std::runtime_error("CreateProcessW for cooperative target failed");
    }
    const UniqueHandle process(process_information.hProcess);
    const UniqueHandle thread(process_information.hThread);

    try {
        bool ready = false;
        for (int attempt = 0; attempt < 250; ++attempt) {
            if (std::filesystem::exists(ready_marker)) {
                ready = true;
                break;
            }
            if (WaitForSingleObject(process.get(), 0) == WAIT_OBJECT_0) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        if (!ready) {
            throw std::runtime_error("cooperative target did not become ready");
        }

        const std::string probe_data = "agent-edr-benign-remote-write";
        const auto remote_buffer = VirtualAllocEx(process.get(), nullptr, probe_data.size(),
                                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (remote_buffer == nullptr) {
            throw std::runtime_error("VirtualAllocEx failed");
        }

        SIZE_T bytes_written = 0;
        if (!WriteProcessMemory(process.get(), remote_buffer, probe_data.data(), probe_data.size(),
                                &bytes_written) ||
            bytes_written != probe_data.size()) {
            throw std::runtime_error("WriteProcessMemory failed");
        }

        // Queue an existing signed system routine. No executable bytes or shellcode
        // are written to the target; this is only a controlled execution-transfer signal.
        if (QueueUserAPC(remote_sleep_address(process_information.dwProcessId), thread.get(), 1) ==
            0) {
            throw std::runtime_error("QueueUserAPC failed");
        }

        const auto wait = WaitForSingleObject(process.get(), 10'000);
        if (wait != WAIT_OBJECT_0) {
            throw std::runtime_error("cooperative target timed out");
        }
        DWORD exit_code = 0;
        if (!GetExitCodeProcess(process.get(), &exit_code) || exit_code != 0) {
            throw std::runtime_error("cooperative target failed");
        }
        if (!std::filesystem::exists(marker)) {
            throw std::runtime_error("cooperative target marker was not created");
        }
    } catch (...) {
        TerminateProcess(process.get(), ERROR_PROCESS_ABORTED);
        WaitForSingleObject(process.get(), 5'000);
        throw;
    }

    std::cout << "simulation=remote_allocate+remote_write+remote_apc\n"
              << "target_pid=" << process_information.dwProcessId << '\n'
              << "payload=none\n"
              << "remote_memory_protection=PAGE_READWRITE\n";
    return 0;
}

}  // namespace

int wmain(int argument_count, wchar_t* arguments[]) {
    if (argument_count != 3) {
        std::wcerr
            << L"usage: agent-edr-injection-simulator <cooperative-target.exe> <marker-path>\n";
        return 2;
    }
    try {
        return run_simulation(std::filesystem::absolute(arguments[1]),
                              std::filesystem::absolute(arguments[2]));
    } catch (const std::exception& error) {
        std::cerr << "simulation failed: " << error.what() << '\n';
        return 1;
    }
}
