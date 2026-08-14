#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "agent_edr/integrations/workbuddy_context.hpp"

namespace agent_edr {

enum class SandboxIpcMessageKind {
    RunExecutableRequest,
    RunExecutableResponse,
};

// Sanitized view of one sandbox-cli JSONL message. It intentionally excludes
// executable paths, arguments, display commands, and unrelated environment.
struct SandboxIpcMessage {
    SandboxIpcMessageKind kind{};
    std::string session_uid;
    std::string message_id;
    EnvironmentMap agent_environment;
    bool success{};
    std::uint32_t pid{};
    std::string process_id;
};

struct SandboxCliConfigRewrite {
    std::string original_ipc_address;
    std::string rewritten_json;
};

// Returns nullopt for commands other than RunExecutable. Malformed JSON and
// duplicate fields are rejected instead of guessed from text fragments.
[[nodiscard]] std::optional<SandboxIpcMessage> parse_sandbox_ipc_message(
    std::string_view line);

// Rewrites only the top-level ipcAddress string. Duplicate fields, malformed
// JSON, and unsafe pipe-name characters are rejected.
[[nodiscard]] SandboxCliConfigRewrite rewrite_sandbox_cli_ipc_address(
    std::string_view config_json, std::string_view replacement);

}  // namespace agent_edr
