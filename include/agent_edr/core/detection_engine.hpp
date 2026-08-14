#pragma once

#include <string>
#include <unordered_map>
#include <vector>

#include "agent_edr/domain/events.hpp"

namespace agent_edr {

class DetectionEngine {
   public:
    [[nodiscard]] std::vector<Finding> evaluate(const OcsfEvent& event);

   private:
    struct InjectionSequence {
        std::uint64_t allocate_time_ms{};
        std::uint64_t write_time_ms{};
        std::string allocate_event_uid;
        std::string write_event_uid;
    };

    std::unordered_map<std::string, InjectionSequence> injection_sequences_;
};

}  // namespace agent_edr
