#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include "agent_edr/domain/events.hpp"
#include "agent_edr/integrations/sandbox_execution_correlator.hpp"

namespace agent_edr {

struct SandboxIpcBridgeConfig {
    std::string device_uid;
    std::string boot_uid;
};

struct SandboxIpcBridgeHealth {
    std::uint64_t client_messages{};
    std::uint64_t server_messages{};
    std::uint64_t ignored_messages{};
    std::uint64_t parse_failures{};
    std::uint64_t direction_failures{};
    std::uint64_t process_identity_failures{};
    std::uint64_t bindings_emitted{};
    SandboxCorrelationHealth correlation;
};

// Converts sanitized RunExecutable request/response pairs into Binding events.
// A future Named Pipe relay can forward the original bytes unchanged and call
// this bridge on each complete JSONL line.
class SandboxIpcAttributionBridge {
   public:
    using BindingCallback = std::function<void(const RawEvent&)>;

    SandboxIpcAttributionBridge(SandboxIpcBridgeConfig config,
                                BindingCallback binding_callback);
    ~SandboxIpcAttributionBridge();

    SandboxIpcAttributionBridge(const SandboxIpcAttributionBridge&) = delete;
    SandboxIpcAttributionBridge& operator=(const SandboxIpcAttributionBridge&) = delete;

    void observe_client_message(std::string_view line, std::uint64_t time_ms);
    void observe_server_message(std::string_view line, std::uint64_t time_ms);
    [[nodiscard]] SandboxIpcBridgeHealth health() const;

   private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace agent_edr
