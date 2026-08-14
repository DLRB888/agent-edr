#pragma once

#include <deque>
#include <unordered_set>
#include <vector>

#include "agent_edr/core/detection_engine.hpp"
#include "agent_edr/core/entity_resolver.hpp"
#include "agent_edr/core/graph_builder.hpp"
#include "agent_edr/core/ocsf_normalizer.hpp"

namespace agent_edr {

class Pipeline {
   public:
    Pipeline();
    void ingest(const RawEvent& event);

    [[nodiscard]] const std::vector<OcsfEvent>& events() const { return events_; }
    [[nodiscard]] const std::vector<Finding>& findings() const { return findings_; }
    [[nodiscard]] const GraphSnapshot& graph() const { return graph_builder_.snapshot(); }
    [[nodiscard]] std::size_t pending_attribution_events() const {
        return pending_attribution_events_.size();
    }

   private:
    void ingest_ready(const RawEvent& event);
    void replay_attributed_events();

    EntityResolver resolver_;
    OcsfNormalizer normalizer_;
    GraphBuilder graph_builder_;
    DetectionEngine detection_engine_;
    std::unordered_set<std::string> seen_event_uids_;
    std::unordered_set<std::string> pending_event_uids_;
    std::deque<RawEvent> pending_attribution_events_;
    std::vector<OcsfEvent> events_;
    std::vector<Finding> findings_;
};

}  // namespace agent_edr
