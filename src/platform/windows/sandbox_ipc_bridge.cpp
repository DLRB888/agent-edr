#include "agent_edr/platform/sandbox_ipc_bridge.hpp"

#define NOMINMAX
#include <Windows.h>

#include <cstdint>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include "agent_edr/integrations/sandbox_ipc_protocol.hpp"

namespace agent_edr {
namespace {

constexpr std::uint64_t kWindowsToUnixEpoch100ns = 116'444'736'000'000'000ULL;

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

std::uint64_t file_time_to_unix_ms(const FILETIME& file_time) {
    ULARGE_INTEGER value{};
    value.LowPart = file_time.dwLowDateTime;
    value.HighPart = file_time.dwHighDateTime;
    if (value.QuadPart <= kWindowsToUnixEpoch100ns) {
        return 0;
    }
    return (value.QuadPart - kWindowsToUnixEpoch100ns) / 10'000ULL;
}

std::string utf8_from_wide(std::wstring_view value) {
    if (value.empty()) {
        return {};
    }
    const auto required = WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        throw std::runtime_error("failed to encode sandbox process image as UTF-8");
    }
    std::string result(static_cast<std::size_t>(required), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(),
                        required, nullptr, nullptr);
    return result;
}

ProcessRef query_process(std::uint32_t pid) {
    const UniqueHandle process(
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid)));
    if (!process) {
        throw std::runtime_error("OpenProcess failed for sandbox response PID");
    }

    FILETIME creation{};
    FILETIME exit{};
    FILETIME kernel{};
    FILETIME user{};
    if (!GetProcessTimes(process.get(), &creation, &exit, &kernel, &user)) {
        throw std::runtime_error("GetProcessTimes failed for sandbox response PID");
    }

    std::wstring image(32'768, L'\0');
    DWORD image_size = static_cast<DWORD>(image.size());
    if (!QueryFullProcessImageNameW(process.get(), 0, image.data(), &image_size)) {
        throw std::runtime_error("QueryFullProcessImageNameW failed for sandbox response PID");
    }
    image.resize(image_size);
    return ProcessRef{pid, file_time_to_unix_ms(creation), {}, utf8_from_wide(image)};
}

}  // namespace

class SandboxIpcAttributionBridge::Impl {
   public:
    Impl(SandboxIpcBridgeConfig config, BindingCallback callback)
        : config_(std::move(config)), callback_(std::move(callback)) {
        if (config_.device_uid.empty() || config_.boot_uid.empty() || !callback_) {
            throw std::invalid_argument(
                "sandbox IPC bridge requires device, boot, and Binding callback");
        }
    }

    void observe_client(std::string_view line, std::uint64_t time_ms) {
        {
            std::scoped_lock lock(mutex_);
            ++health_.client_messages;
        }
        std::optional<SandboxIpcMessage> message;
        try {
            message = parse_sandbox_ipc_message(line);
        } catch (...) {
            std::scoped_lock lock(mutex_);
            ++health_.parse_failures;
            throw;
        }
        if (!message) {
            std::scoped_lock lock(mutex_);
            ++health_.ignored_messages;
            return;
        }
        if (message->kind != SandboxIpcMessageKind::RunExecutableRequest) {
            std::scoped_lock lock(mutex_);
            ++health_.direction_failures;
            return;
        }
        std::scoped_lock lock(mutex_);
        correlator_.observe_request({message->message_id,
                                     message->session_uid,
                                     message->agent_environment,
                                     config_.device_uid,
                                     config_.boot_uid,
                                     time_ms});
    }

    void observe_server(std::string_view line, std::uint64_t time_ms) {
        {
            std::scoped_lock lock(mutex_);
            ++health_.server_messages;
        }
        std::optional<SandboxIpcMessage> message;
        try {
            message = parse_sandbox_ipc_message(line);
        } catch (...) {
            std::scoped_lock lock(mutex_);
            ++health_.parse_failures;
            throw;
        }
        if (!message) {
            std::scoped_lock lock(mutex_);
            ++health_.ignored_messages;
            return;
        }
        if (message->kind != SandboxIpcMessageKind::RunExecutableResponse) {
            std::scoped_lock lock(mutex_);
            ++health_.direction_failures;
            return;
        }

        ProcessRef process;
        if (message->success && message->pid != 0) {
            try {
                process = query_process(message->pid);
            } catch (...) {
                std::scoped_lock lock(mutex_);
                ++health_.process_identity_failures;
                process.pid = message->pid;
            }
        }
        std::optional<RawEvent> binding;
        {
            std::scoped_lock lock(mutex_);
            binding = correlator_.observe_response({
                message->message_id,
                message->session_uid,
                message->success,
                std::move(process),
                time_ms,
            });
        }
        if (!binding) {
            return;
        }
        callback_(*binding);
        std::scoped_lock lock(mutex_);
        ++health_.bindings_emitted;
    }

    [[nodiscard]] SandboxIpcBridgeHealth health() const {
        std::scoped_lock lock(mutex_);
        auto snapshot = health_;
        snapshot.correlation = correlator_.health();
        return snapshot;
    }

   private:
    SandboxIpcBridgeConfig config_;
    BindingCallback callback_;
    SandboxExecutionCorrelator correlator_;
    mutable std::mutex mutex_;
    SandboxIpcBridgeHealth health_;
};

SandboxIpcAttributionBridge::SandboxIpcAttributionBridge(SandboxIpcBridgeConfig config,
                                                         BindingCallback binding_callback)
    : impl_(std::make_unique<Impl>(std::move(config), std::move(binding_callback))) {}

SandboxIpcAttributionBridge::~SandboxIpcAttributionBridge() = default;

void SandboxIpcAttributionBridge::observe_client_message(std::string_view line,
                                                         std::uint64_t time_ms) {
    impl_->observe_client(line, time_ms);
}

void SandboxIpcAttributionBridge::observe_server_message(std::string_view line,
                                                         std::uint64_t time_ms) {
    impl_->observe_server(line, time_ms);
}

SandboxIpcBridgeHealth SandboxIpcAttributionBridge::health() const { return impl_->health(); }

}  // namespace agent_edr
