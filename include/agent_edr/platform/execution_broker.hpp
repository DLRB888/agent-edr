#pragma once

#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>

#include "agent_edr/domain/events.hpp"

namespace agent_edr {

enum class ExecutionStage {
    ValidateRequest,
    CreateSuspendedProcess,
    ReadProcessIdentity,
    PersistBinding,
    ResumeProcess,
    WaitForExit,
};

[[nodiscard]] std::string_view execution_stage_name(ExecutionStage stage);

class ExecutionError final : public std::runtime_error {
   public:
    ExecutionError(ExecutionStage stage, std::uint32_t native_error, std::string message);

    [[nodiscard]] ExecutionStage stage() const noexcept { return stage_; }
    [[nodiscard]] std::uint32_t native_error() const noexcept { return native_error_; }

   private:
    ExecutionStage stage_;
    std::uint32_t native_error_;
};

// A BindingStore is the commit point between the Agent world and Windows.
// persist_binding must not return until the record is durable.
class BindingStore {
   public:
    virtual ~BindingStore() = default;
    virtual void persist_binding(const RawEvent& binding) = 0;
    virtual void persist_status(std::string_view execution_uid, std::string_view status,
                                std::string_view detail) = 0;
};

// Minimal M1 persistence: append-only JSON Lines with FlushFileBuffers after
// every record. This is not file telemetry and does not introduce a database.
class FileBindingStore final : public BindingStore {
   public:
    explicit FileBindingStore(std::filesystem::path journal_path);

    void persist_binding(const RawEvent& binding) override;
    void persist_status(std::string_view execution_uid, std::string_view status,
                        std::string_view detail) override;

   private:
    void append_durable(std::string_view line);

    std::filesystem::path journal_path_;
    std::mutex mutex_;
};

struct ExecutionRequest {
    AgentContext context;
    std::string device_uid;
    std::string boot_uid;
    std::wstring command_line;
    std::wstring working_directory;
    // A transparent Agent-tool proxy needs the real tool to keep using the
    // stdin/stdout/stderr handles that WorkBuddy gave to the proxy.
    bool inherit_standard_handles{};
    // Normal Broker calls return after resume. A transparent proxy waits so
    // its own exit code and lifetime continue to represent the real tool.
    bool wait_for_exit{};
};

struct ExecutionResult {
    RawEvent binding_event;
    std::uint32_t pid{};
    std::uint64_t process_start_time_ms{};
    std::string root_process_uid;
    bool process_exited{};
    std::uint32_t exit_code{};
};

class ExecutionBroker {
   public:
    using BindingReadyCallback = std::function<void(const RawEvent&)>;

    explicit ExecutionBroker(std::shared_ptr<BindingStore> binding_store);
    [[nodiscard]] ExecutionResult execute(const ExecutionRequest& request,
                                          BindingReadyCallback binding_ready = {});

   private:
    std::shared_ptr<BindingStore> binding_store_;
};

}  // namespace agent_edr
