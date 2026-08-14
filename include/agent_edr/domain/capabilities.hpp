#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace agent_edr {

// A capability state describes what the Agent can prove now. "Planned" must
// never be presented as an active sensor, and "Blocked" preserves a real
// failure instead of silently degrading evidence quality.
enum class CapabilityState {
    Disabled,
    Planned,
    Starting,
    Available,
    Degraded,
    Blocked,
    Stopped,
};

[[nodiscard]] std::string_view capability_state_name(CapabilityState state);

struct CapabilityStatus {
    std::string uid;
    CapabilityState state{CapabilityState::Disabled};
    bool required{};
    std::uint32_t last_error{};
    std::string detail;
};

struct AgentRuntimeHealth {
    bool running{};
    bool ready{};
    std::vector<CapabilityStatus> capabilities;
};

}  // namespace agent_edr
