#include "agent_edr/platform/execution_broker.hpp"

#include "agent_edr/core/uid.hpp"
#include "agent_edr/platform/binding_journal.hpp"

#define NOMINMAX
#include <Windows.h>
#include <objbase.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace agent_edr {
namespace {

constexpr std::uint64_t kWindowsToUnixEpoch100ns = 116'444'736'000'000'000ULL;

std::string windows_error_message(DWORD error);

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

    HANDLE release() noexcept {
        const auto handle = handle_;
        handle_ = nullptr;
        return handle;
    }

    void reset(HANDLE handle = nullptr) noexcept {
        if (*this) {
            CloseHandle(handle_);
        }
        handle_ = handle;
    }

   private:
    HANDLE handle_{};
};

class StartupAttributeList {
   public:
    explicit StartupAttributeList(const std::array<HANDLE, 3>& handles) {
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        storage_.resize(bytes);
        list_ = reinterpret_cast<PPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());
        if (!InitializeProcThreadAttributeList(list_, 1, 0, &bytes)) {
            const auto error = GetLastError();
            throw ExecutionError(ExecutionStage::CreateSuspendedProcess, error,
                                 "failed to initialize inherited-handle list: " +
                                     windows_error_message(error));
        }
        initialized_ = true;
        if (!UpdateProcThreadAttribute(list_, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                       const_cast<HANDLE*>(handles.data()),
                                       sizeof(HANDLE) * handles.size(), nullptr, nullptr)) {
            const auto error = GetLastError();
            DeleteProcThreadAttributeList(list_);
            initialized_ = false;
            throw ExecutionError(ExecutionStage::CreateSuspendedProcess, error,
                                 "failed to restrict inherited handles: " +
                                     windows_error_message(error));
        }
    }

    ~StartupAttributeList() {
        if (initialized_) {
            DeleteProcThreadAttributeList(list_);
        }
    }

    StartupAttributeList(const StartupAttributeList&) = delete;
    StartupAttributeList& operator=(const StartupAttributeList&) = delete;

    [[nodiscard]] PPROC_THREAD_ATTRIBUTE_LIST get() const noexcept { return list_; }

   private:
    std::vector<std::byte> storage_;
    PPROC_THREAD_ATTRIBUTE_LIST list_{};
    bool initialized_{};
};

std::uint64_t file_time_to_unix_ms(const FILETIME& file_time) {
    ULARGE_INTEGER value{};
    value.LowPart = file_time.dwLowDateTime;
    value.HighPart = file_time.dwHighDateTime;
    if (value.QuadPart <= kWindowsToUnixEpoch100ns) {
        return 0;
    }
    return (value.QuadPart - kWindowsToUnixEpoch100ns) / 10'000ULL;
}

std::uint64_t current_unix_ms() {
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    return file_time_to_unix_ms(now);
}

std::string utf8_from_wide(std::wstring_view value) {
    if (value.empty()) {
        return {};
    }
    const auto required = WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        throw ExecutionError(ExecutionStage::ReadProcessIdentity, GetLastError(),
                             "failed to convert UTF-16 text to UTF-8");
    }
    std::string result(static_cast<std::size_t>(required), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(),
                        required, nullptr, nullptr);
    return result;
}

std::string windows_error_message(DWORD error) {
    wchar_t* buffer = nullptr;
    const auto length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, error, 0, reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    if (length == 0 || buffer == nullptr) {
        return "Windows error " + std::to_string(error);
    }
    const std::wstring_view message(buffer, length);
    std::string result;
    try {
        result = utf8_from_wide(message);
    } catch (...) {
        result = "Windows error " + std::to_string(error);
    }
    LocalFree(buffer);
    while (!result.empty() &&
           (result.back() == '\r' || result.back() == '\n' || result.back() == ' ')) {
        result.pop_back();
    }
    return result;
}

UniqueHandle inheritable_standard_handle(DWORD standard_handle, DWORD fallback_access) {
    const auto source = GetStdHandle(standard_handle);
    if (source != nullptr && source != INVALID_HANDLE_VALUE) {
        HANDLE duplicate = nullptr;
        if (DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(), &duplicate, 0, TRUE,
                            DUPLICATE_SAME_ACCESS)) {
            return UniqueHandle(duplicate);
        }
    }

    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    const auto fallback = CreateFileW(L"NUL", fallback_access,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL, nullptr);
    if (fallback == INVALID_HANDLE_VALUE) {
        const auto error = GetLastError();
        throw ExecutionError(ExecutionStage::CreateSuspendedProcess, error,
                             "failed to prepare a standard handle: " +
                                 windows_error_message(error));
    }
    return UniqueHandle(fallback);
}

std::string make_execution_uid() {
    GUID guid{};
    const auto status = CoCreateGuid(&guid);
    if (FAILED(status)) {
        throw ExecutionError(ExecutionStage::ValidateRequest, static_cast<std::uint32_t>(status),
                             "failed to generate execution UID");
    }
    std::ostringstream output;
    output << "exec-" << std::hex << std::setfill('0') << std::setw(8) << guid.Data1 << '-'
           << std::setw(4) << guid.Data2 << '-' << std::setw(4) << guid.Data3 << '-' << std::setw(2)
           << static_cast<unsigned int>(guid.Data4[0]) << std::setw(2)
           << static_cast<unsigned int>(guid.Data4[1]) << '-';
    for (std::size_t index = 2; index < std::size(guid.Data4); ++index) {
        output << std::setw(2) << static_cast<unsigned int>(guid.Data4[index]);
    }
    return output.str();
}

std::uint64_t process_creation_time_ms(HANDLE process) {
    FILETIME creation{};
    FILETIME exit{};
    FILETIME kernel{};
    FILETIME user{};
    if (!GetProcessTimes(process, &creation, &exit, &kernel, &user)) {
        const auto error = GetLastError();
        throw ExecutionError(ExecutionStage::ReadProcessIdentity, error,
                             "GetProcessTimes failed: " + windows_error_message(error));
    }
    return file_time_to_unix_ms(creation);
}

std::string process_image(HANDLE process) {
    std::wstring buffer(32'768, L'\0');
    DWORD size = static_cast<DWORD>(buffer.size());
    if (!QueryFullProcessImageNameW(process, 0, buffer.data(), &size)) {
        const auto error = GetLastError();
        throw ExecutionError(ExecutionStage::ReadProcessIdentity, error,
                             "QueryFullProcessImageNameW failed: " + windows_error_message(error));
    }
    buffer.resize(size);
    return utf8_from_wide(buffer);
}

void validate_request(const ExecutionRequest& request) {
    if (request.context.session_uid.empty() || request.context.tool_call_uid.empty()) {
        throw ExecutionError(ExecutionStage::ValidateRequest, ERROR_INVALID_PARAMETER,
                             "session and tool call UIDs are required");
    }
    if (request.device_uid.empty() || request.boot_uid.empty() || request.command_line.empty()) {
        throw ExecutionError(ExecutionStage::ValidateRequest, ERROR_INVALID_PARAMETER,
                             "device UID, boot UID and command line are required");
    }
}

}  // namespace

std::string_view execution_stage_name(ExecutionStage stage) {
    switch (stage) {
        case ExecutionStage::ValidateRequest:
            return "validate_request";
        case ExecutionStage::CreateSuspendedProcess:
            return "create_process";
        case ExecutionStage::ReadProcessIdentity:
            return "read_process_identity";
        case ExecutionStage::PersistBinding:
            return "persist_binding";
        case ExecutionStage::ResumeProcess:
            return "resume_process";
        case ExecutionStage::WaitForExit:
            return "wait_for_exit";
    }
    return "unknown";
}

ExecutionError::ExecutionError(ExecutionStage stage, std::uint32_t native_error,
                               std::string message)
    : std::runtime_error(std::move(message)), stage_(stage), native_error_(native_error) {}

FileBindingStore::FileBindingStore(std::filesystem::path journal_path)
    : journal_path_(std::move(journal_path)) {
    if (journal_path_.empty()) {
        throw std::invalid_argument("binding journal path cannot be empty");
    }
    const auto parent = journal_path_.parent_path();
    if (!parent.empty()) {
        std::filesystem::create_directories(parent);
    }
}

void FileBindingStore::persist_binding(const RawEvent& binding) {
    append_durable(serialize_execution_binding(binding));
}

void FileBindingStore::persist_status(std::string_view execution_uid, std::string_view status,
                                      std::string_view detail) {
    append_durable(serialize_execution_status(current_unix_ms(), execution_uid, status, detail));
}

void FileBindingStore::append_durable(std::string_view line) {
    std::scoped_lock lock(mutex_);
    const UniqueHandle file(CreateFileW(journal_path_.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
                                        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) {
        const auto error = GetLastError();
        throw ExecutionError(
            ExecutionStage::PersistBinding, error,
            "CreateFileW for binding journal failed: " + windows_error_message(error));
    }

    std::string record(line);
    record.push_back('\n');
    DWORD written = 0;
    if (!WriteFile(file.get(), record.data(), static_cast<DWORD>(record.size()), &written,
                   nullptr) ||
        written != record.size()) {
        const auto error = GetLastError();
        throw ExecutionError(
            ExecutionStage::PersistBinding, error,
            "WriteFile for binding journal failed: " + windows_error_message(error));
    }
    if (!FlushFileBuffers(file.get())) {
        const auto error = GetLastError();
        throw ExecutionError(
            ExecutionStage::PersistBinding, error,
            "FlushFileBuffers for binding journal failed: " + windows_error_message(error));
    }
}

ExecutionBroker::ExecutionBroker(std::shared_ptr<BindingStore> binding_store)
    : binding_store_(std::move(binding_store)) {
    if (!binding_store_) {
        throw std::invalid_argument("ExecutionBroker requires a BindingStore");
    }
}

ExecutionResult ExecutionBroker::execute(const ExecutionRequest& request,
                                         BindingReadyCallback binding_ready) {
    validate_request(request);

    auto context = request.context;
    if (context.execution_uid.empty()) {
        context.execution_uid = make_execution_uid();
    }

    std::vector<wchar_t> command_line(request.command_line.begin(), request.command_line.end());
    command_line.push_back(L'\0');

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    PROCESS_INFORMATION process_info{};
    const wchar_t* working_directory =
        request.working_directory.empty() ? nullptr : request.working_directory.c_str();

    std::array<UniqueHandle, 3> inherited_handles;
    std::array<HANDLE, 3> raw_inherited_handles{};
    std::unique_ptr<StartupAttributeList> attribute_list;
    BOOL inherit_handles = FALSE;
    DWORD creation_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    if (request.inherit_standard_handles) {
        inherited_handles = {
            inheritable_standard_handle(STD_INPUT_HANDLE, GENERIC_READ),
            inheritable_standard_handle(STD_OUTPUT_HANDLE, GENERIC_WRITE),
            inheritable_standard_handle(STD_ERROR_HANDLE, GENERIC_WRITE),
        };
        for (std::size_t index = 0; index < inherited_handles.size(); ++index) {
            raw_inherited_handles[index] = inherited_handles[index].get();
        }
        startup.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = raw_inherited_handles[0];
        startup.StartupInfo.hStdOutput = raw_inherited_handles[1];
        startup.StartupInfo.hStdError = raw_inherited_handles[2];
        attribute_list = std::make_unique<StartupAttributeList>(raw_inherited_handles);
        startup.lpAttributeList = attribute_list->get();
        inherit_handles = TRUE;
        creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
    }

    if (!CreateProcessW(nullptr, command_line.data(), nullptr, nullptr, inherit_handles,
                        creation_flags, nullptr, working_directory, &startup.StartupInfo,
                        &process_info)) {
        const auto error = GetLastError();
        throw ExecutionError(ExecutionStage::CreateSuspendedProcess, error,
                             "CreateProcessW failed: " + windows_error_message(error));
    }

    UniqueHandle process(process_info.hProcess);
    UniqueHandle thread(process_info.hThread);

    ProcessRef root_process;
    try {
        root_process = ProcessRef{
            process_info.dwProcessId,
            process_creation_time_ms(process.get()),
            {},
            process_image(process.get()),
        };
    } catch (...) {
        TerminateProcess(process.get(), ERROR_PROCESS_ABORTED);
        WaitForSingleObject(process.get(), 5'000);
        throw;
    }

    const auto binding_time = current_unix_ms();
    const auto event_material = context.execution_uid + '|' + std::to_string(root_process.pid) +
                                '|' + std::to_string(root_process.start_time_ms);
    RawEvent binding{
        RawEventKind::ExecutionBinding,
        stable_uid("event", event_material),
        binding_time,
        request.device_uid,
        request.boot_uid,
        {},
        root_process,
        {},
        {},
        context,
        {},
    };

    try {
        binding_store_->persist_binding(binding);
        if (binding_ready) {
            binding_ready(binding);
        }
    } catch (const std::exception& error) {
        TerminateProcess(process.get(), ERROR_PROCESS_ABORTED);
        WaitForSingleObject(process.get(), 5'000);
        throw ExecutionError(ExecutionStage::PersistBinding, GetLastError(),
                             std::string{"binding persistence failed: "} + error.what());
    }

    if (ResumeThread(thread.get()) == static_cast<DWORD>(-1)) {
        const auto error = GetLastError();
        TerminateProcess(process.get(), ERROR_PROCESS_ABORTED);
        WaitForSingleObject(process.get(), 5'000);
        try {
            binding_store_->persist_status(context.execution_uid, "resume_failed",
                                           windows_error_message(error));
        } catch (...) {
            // The thrown ExecutionError below still exposes the primary failure.
        }
        throw ExecutionError(ExecutionStage::ResumeProcess, error,
                             "ResumeThread failed: " + windows_error_message(error));
    }

    binding_store_->persist_status(context.execution_uid, "resumed", "");

    bool process_exited = false;
    DWORD exit_code = 0;
    if (request.wait_for_exit) {
        const auto wait_status = WaitForSingleObject(process.get(), INFINITE);
        if (wait_status != WAIT_OBJECT_0) {
            const auto error = GetLastError();
            throw ExecutionError(ExecutionStage::WaitForExit, error,
                                 "waiting for tool process failed: " +
                                     windows_error_message(error));
        }
        if (!GetExitCodeProcess(process.get(), &exit_code)) {
            const auto error = GetLastError();
            throw ExecutionError(ExecutionStage::WaitForExit, error,
                                 "reading tool exit code failed: " +
                                     windows_error_message(error));
        }
        process_exited = true;
        binding_store_->persist_status(context.execution_uid, "exited",
                                       "exit_code=" + std::to_string(exit_code));
    }

    return ExecutionResult{
        binding,
        root_process.pid,
        root_process.start_time_ms,
        process_uid(request.device_uid, request.boot_uid, root_process),
        process_exited,
        exit_code,
    };
}

}  // namespace agent_edr
