#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include "agent_edr/domain/events.hpp"

namespace agent_edr {

struct GraphEdge {
    std::string uid;
    std::string source_uid;
    std::string relation;
    std::string target_uid;
    std::string evidence_event_uid;
    std::uint64_t time_ms{};
    std::string correlation_method;
    std::string correlation_confidence;
};

struct GraphSnapshot {
    std::unordered_map<std::string, EntityRef> nodes;
    std::vector<GraphEdge> edges;
};

}  // namespace agent_edr
