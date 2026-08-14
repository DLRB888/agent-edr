#pragma once

#include <functional>
#include <memory>

#include "agent_edr/domain/events.hpp"
#include "agent_edr/platform/etw_collector.hpp"

namespace agent_edr {

// Collects only the remote process-memory operations needed by the injection
// review. It deliberately remains separate from Process Start/Stop collection
// because the providers have different permissions, schemas and failure modes.
class ThreatIntelligenceCollector {
   public:
    using EventCallback = std::function<void(const RawEvent&)>;
    using HealthCallback = std::function<void(const EtwCollectorHealth&)>;

    explicit ThreatIntelligenceCollector(EtwCollectorConfig config);
    ~ThreatIntelligenceCollector();

    ThreatIntelligenceCollector(const ThreatIntelligenceCollector&) = delete;
    ThreatIntelligenceCollector& operator=(const ThreatIntelligenceCollector&) = delete;

    void start(EventCallback callback, HealthCallback health_callback = {});
    void stop();
    [[nodiscard]] EtwCollectorHealth health() const;

   private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace agent_edr
