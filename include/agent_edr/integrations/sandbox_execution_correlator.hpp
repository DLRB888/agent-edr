#pragma once

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

#include "agent_edr/domain/events.hpp"
#include "agent_edr/integrations/workbuddy_context.hpp"

namespace agent_edr {

// A RunExecutable request is observed before sandbox-cli starts the process.
// Keep only correlation identifiers. Commands, arguments, and unrelated
// environment values may contain secrets and do not belong in this component.
struct SandboxRunRequest {
    std::string message_id;
    std::string session_uid;
    EnvironmentMap agent_environment;
    std::string device_uid;
    std::string boot_uid;
    std::uint64_t time_ms{};
};

// The sandbox response supplies a PID. The IPC adapter must resolve the exact
// process start time while that PID is still alive before calling correlator.
struct SandboxRunResponse {
    std::string message_id;
    std::string session_uid;
    bool success{};
    ProcessRef process;
    std::uint64_t time_ms{};
};

struct SandboxCorrelationHealth {
    std::uint64_t requests_observed{};
    std::uint64_t bindings_created{};
    std::uint64_t failed_responses{};
    std::uint64_t unobservable_processes{};
    std::uint64_t orphan_responses{};
    std::uint64_t session_mismatches{};
    std::uint64_t duplicate_requests{};
    std::uint64_t expired_requests{};
    std::size_t pending_requests{};
};

class SandboxExecutionCorrelator {
   public:
    void observe_request(const SandboxRunRequest& request);
    [[nodiscard]] std::optional<RawEvent> observe_response(
        const SandboxRunResponse& response);
    void expire_before(std::uint64_t oldest_allowed_time_ms);
    [[nodiscard]] SandboxCorrelationHealth health() const;

   private:
    struct PendingRequest {
        AgentContext context;
        std::string session_uid;
        std::string device_uid;
        std::string boot_uid;
        std::uint64_t time_ms{};
    };

    mutable std::mutex mutex_;
    std::unordered_map<std::string, PendingRequest> pending_;
    SandboxCorrelationHealth health_;
};

}  // namespace agent_edr
