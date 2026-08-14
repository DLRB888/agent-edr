#pragma once

#include <string>
#include <string_view>
#include <unordered_map>

#include "agent_edr/domain/events.hpp"

namespace agent_edr {

using EnvironmentMap = std::unordered_map<std::string, std::string>;

// Converts identifiers that WorkBuddy 5.3.11 places in tool-process
// environments into AgentContext. Missing Turn/Message identifiers remain
// empty and are marked partial; the adapter never invents conversation nodes.
[[nodiscard]] AgentContext workbuddy_context_from_environment(const EnvironmentMap& environment);

[[nodiscard]] std::string_view workbuddy_session_variable();
[[nodiscard]] std::string_view workbuddy_tool_call_variable();
[[nodiscard]] std::string_view workbuddy_conversation_request_variable();

}  // namespace agent_edr
