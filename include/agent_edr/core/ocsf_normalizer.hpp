#pragma once

#include "agent_edr/core/entity_resolver.hpp"
#include "agent_edr/domain/events.hpp"

namespace agent_edr {

class OcsfNormalizer {
   public:
    explicit OcsfNormalizer(const EntityResolver& resolver) : resolver_(resolver) {}
    [[nodiscard]] OcsfEvent normalize(const RawEvent& event) const;

   private:
    const EntityResolver& resolver_;
};

}  // namespace agent_edr
