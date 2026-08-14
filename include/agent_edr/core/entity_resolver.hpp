#pragma once

#include <string>
#include <unordered_map>

#include "agent_edr/domain/events.hpp"

namespace agent_edr {

class EntityResolver {
   public:
    void bind_execution(const RawEvent& event);
    void observe_process_start(const RawEvent& event);
    void observe_process_stop(const RawEvent& event);

    [[nodiscard]] EntityRef resolve_process(const RawEvent& event, const ProcessRef& process) const;
    [[nodiscard]] AgentContext context_for_process(const RawEvent& event,
                                                   const ProcessRef& process) const;

   private:
    struct PendingBinding {
        ProcessRef process;
        AgentContext context;
    };

    struct ProcessState {
        ProcessRef process;
        EntityRef entity;
        AgentContext context;
        std::string parent_uid;
        std::uint32_t parent_pid{};
    };

    void propagate_context_to_descendants(const ProcessState& root);

    std::unordered_map<std::string, PendingBinding> pending_bindings_;
    std::unordered_map<std::string, ProcessState> processes_;
};

}  // namespace agent_edr
