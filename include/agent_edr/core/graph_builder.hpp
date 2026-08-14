#pragma once

#include "agent_edr/domain/graph.hpp"

namespace agent_edr {

class GraphBuilder {
   public:
    void ingest(const OcsfEvent& event);
    [[nodiscard]] const GraphSnapshot& snapshot() const { return graph_; }

   private:
    GraphSnapshot graph_;
};

}  // namespace agent_edr
