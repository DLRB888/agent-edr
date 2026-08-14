#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "agent_edr/domain/events.hpp"

namespace agent_edr {

struct EtwCollectorConfig {
    std::string device_uid;
    std::string boot_uid;
};

struct EtwCollectorHealth {
    bool running{};
    std::uint64_t events_received{};
    std::uint64_t events_lost{};
    std::uint64_t buffers_lost{};
    std::uint64_t parse_failures{};
    std::uint32_t last_error{};
    std::string status;
};

class EtwCollector {
   public:
    using EventCallback = std::function<void(const RawEvent&)>;
    using HealthCallback = std::function<void(const EtwCollectorHealth&)>;

    explicit EtwCollector(EtwCollectorConfig config);
    ~EtwCollector();

    EtwCollector(const EtwCollector&) = delete;
    EtwCollector& operator=(const EtwCollector&) = delete;

    void start(EventCallback callback, HealthCallback health_callback = {});
    void stop();
    [[nodiscard]] EtwCollectorHealth health() const;

   private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace agent_edr
