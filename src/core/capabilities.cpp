#include "agent_edr/domain/capabilities.hpp"

namespace agent_edr {

std::string_view capability_state_name(CapabilityState state) {
    switch (state) {
        case CapabilityState::Disabled:
            return "disabled";
        case CapabilityState::Planned:
            return "planned";
        case CapabilityState::Starting:
            return "starting";
        case CapabilityState::Available:
            return "available";
        case CapabilityState::Degraded:
            return "degraded";
        case CapabilityState::Blocked:
            return "blocked";
        case CapabilityState::Stopped:
            return "stopped";
    }
    return "unknown";
}

}  // namespace agent_edr
