#include "agent_edr/integrations/workbuddy_context.hpp"

#include <stdexcept>

namespace agent_edr {
namespace {

constexpr std::string_view kSessionVariable = "CODEBUDDY_SESSION_ID";
constexpr std::string_view kToolCallVariable = "CODEBUDDY_TOOL_CALL_ID";
constexpr std::string_view kConversationRequestVariable = "CODEBUDDY_CONVERSATION_REQUEST_ID";

std::string value_or_empty(const EnvironmentMap& environment, std::string_view name) {
    const auto found = environment.find(std::string(name));
    return found == environment.end() ? std::string{} : found->second;
}

}  // namespace

AgentContext workbuddy_context_from_environment(const EnvironmentMap& environment) {
    const auto session_uid = value_or_empty(environment, kSessionVariable);
    const auto tool_call_uid = value_or_empty(environment, kToolCallVariable);
    if (session_uid.empty() || tool_call_uid.empty()) {
        throw std::invalid_argument(
            "WorkBuddy context requires CODEBUDDY_SESSION_ID and CODEBUDDY_TOOL_CALL_ID");
    }

    AgentContext context;
    context.session_uid = session_uid;
    context.tool_call_uid = tool_call_uid;
    context.conversation_request_uid = value_or_empty(environment, kConversationRequestVariable);
    context.context_status = "partial_missing_turn_and_message";
    return context;
}

std::string_view workbuddy_session_variable() { return kSessionVariable; }

std::string_view workbuddy_tool_call_variable() { return kToolCallVariable; }

std::string_view workbuddy_conversation_request_variable() { return kConversationRequestVariable; }

}  // namespace agent_edr
