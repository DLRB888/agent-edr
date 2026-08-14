#include "agent_edr/core/entity_resolver.hpp"

#include <cstdint>
#include <vector>

#include "agent_edr/core/uid.hpp"

namespace {

constexpr std::uint64_t kProcessStartToleranceMs = 2'000;

std::uint64_t absolute_difference(std::uint64_t left, std::uint64_t right) {
    return left > right ? left - right : right - left;
}

bool can_match_processes(const agent_edr::ProcessRef& left, const agent_edr::ProcessRef& right) {
    if (left.pid == 0 || left.pid != right.pid || left.start_time_ms == 0 ||
        right.start_time_ms == 0) {
        return false;
    }
    if (!left.process_key.empty() && !right.process_key.empty()) {
        return left.process_key == right.process_key;
    }
    return absolute_difference(left.start_time_ms, right.start_time_ms) <= kProcessStartToleranceMs;
}

}  // namespace

namespace agent_edr {

void EntityResolver::bind_execution(const RawEvent& event) {
    const auto key = process_instance_key(event.device_uid, event.boot_uid, event.object_process);
    auto context = event.agent_context;
    context.correlation_method = "execution_broker";
    context.correlation_confidence = "exact";
    // The Process Start event can arrive before the Broker callback reaches the
    // resolver. Attach immediately when exactly one active process instance
    // matches; otherwise keep the binding pending for the ETW event.
    ProcessState* matched_process = nullptr;
    for (auto& [process_key, state] : processes_) {
        (void)process_key;
        if (!can_match_processes(state.process, event.object_process)) {
            continue;
        }
        if (matched_process != nullptr) {
            matched_process = nullptr;
            break;
        }
        matched_process = &state;
    }

    if (matched_process != nullptr) {
        matched_process->context = std::move(context);
        propagate_context_to_descendants(*matched_process);
        return;
    }

    pending_bindings_[key] = PendingBinding{event.object_process, std::move(context)};
}

void EntityResolver::observe_process_start(const RawEvent& event) {
    const auto child_key =
        process_instance_key(event.device_uid, event.boot_uid, event.object_process);
    const auto parent_key =
        process_instance_key(event.device_uid, event.boot_uid, event.actor_process);

    ProcessState* parent_state = nullptr;
    if (const auto direct_parent = processes_.find(parent_key);
        direct_parent != processes_.end()) {
        parent_state = &direct_parent->second;
    } else if (event.actor_process.pid != 0) {
        bool ambiguous = false;
        for (auto& [process_key, state] : processes_) {
            (void)process_key;
            const bool matches = event.actor_process.start_time_ms == 0
                                     ? state.process.pid == event.actor_process.pid
                                     : can_match_processes(state.process, event.actor_process);
            if (!matches) {
                continue;
            }
            if (parent_state != nullptr) {
                ambiguous = true;
                break;
            }
            parent_state = &state;
        }
        if (ambiguous) {
            parent_state = nullptr;
        }
    }

    AgentContext context;
    auto matched_binding = pending_bindings_.end();
    for (auto binding = pending_bindings_.begin(); binding != pending_bindings_.end(); ++binding) {
        if (!can_match_processes(binding->second.process, event.object_process)) {
            continue;
        }
        if (matched_binding != pending_bindings_.end()) {
            matched_binding = pending_bindings_.end();
            break;
        }
        matched_binding = binding;
    }

    if (matched_binding != pending_bindings_.end()) {
        context = matched_binding->second.context;
        pending_bindings_.erase(matched_binding);
    } else if (parent_state != nullptr && !parent_state->context.empty()) {
        context = parent_state->context;
        context.correlation_method = "parent_process";
        context.correlation_confidence = "inherited";
    }

    EntityRef child{
        process_uid(event.device_uid, event.boot_uid, event.object_process),
        "process",
        event.object_process.image,
        event.object_process.pid,
    };

    processes_[child_key] = ProcessState{
        event.object_process,
        child,
        context,
        parent_state != nullptr ? parent_state->entity.uid : std::string{},
        event.actor_process.pid,
    };
}

void EntityResolver::propagate_context_to_descendants(const ProcessState& root) {
    struct ParentContext {
        std::string process_uid;
        std::uint32_t pid{};
        std::uint64_t start_time_ms{};
        AgentContext context;
    };

    std::vector<ParentContext> parents{{
        root.entity.uid,
        root.process.pid,
        root.process.start_time_ms,
        root.context,
    }};
    for (std::size_t index = 0; index < parents.size(); ++index) {
        const auto parent = parents[index];
        for (auto& [process_key, state] : processes_) {
            (void)process_key;
            if (!state.context.empty()) {
                continue;
            }
            const bool exact_parent = state.parent_uid == parent.process_uid;
            const bool unresolved_parent =
                state.parent_uid.empty() && state.parent_pid == parent.pid &&
                state.process.start_time_ms >= parent.start_time_ms;
            if (!exact_parent && !unresolved_parent) {
                continue;
            }
            state.parent_uid = parent.process_uid;
            state.context = parent.context;
            state.context.correlation_method = "parent_process";
            state.context.correlation_confidence = "inherited";
            parents.push_back({state.entity.uid, state.process.pid, state.process.start_time_ms,
                               state.context});
        }
    }
}

void EntityResolver::observe_process_stop(const RawEvent& event) {
    const auto direct_key =
        process_instance_key(event.device_uid, event.boot_uid, event.object_process);
    if (processes_.erase(direct_key) != 0) {
        return;
    }

    // A stop event may expose a ProcessKey while an older provider version only
    // supplied PID + start time at start. Remove only an unambiguous match.
    auto matched = processes_.end();
    for (auto process = processes_.begin(); process != processes_.end(); ++process) {
        if (!can_match_processes(process->second.process, event.object_process)) {
            continue;
        }
        if (matched != processes_.end()) {
            return;
        }
        matched = process;
    }
    if (matched != processes_.end()) {
        processes_.erase(matched);
    }
}

EntityRef EntityResolver::resolve_process(const RawEvent& event, const ProcessRef& process) const {
    const auto key = process_instance_key(event.device_uid, event.boot_uid, process);
    if (const auto found = processes_.find(key); found != processes_.end()) {
        return found->second.entity;
    }
    const ProcessState* matched = nullptr;
    for (const auto& [process_key, state] : processes_) {
        (void)process_key;
        if (!can_match_processes(state.process, process)) {
            continue;
        }
        if (matched != nullptr) {
            matched = nullptr;
            break;
        }
        matched = &state;
    }
    if (matched != nullptr) {
        return matched->entity;
    }
    return EntityRef{
        process_uid(event.device_uid, event.boot_uid, process),
        "process",
        process.image,
        process.pid,
    };
}

AgentContext EntityResolver::context_for_process(const RawEvent& event,
                                                 const ProcessRef& process) const {
    const auto key = process_instance_key(event.device_uid, event.boot_uid, process);
    if (const auto found = processes_.find(key); found != processes_.end()) {
        return found->second.context;
    }
    const ProcessState* matched = nullptr;
    for (const auto& [process_key, state] : processes_) {
        (void)process_key;
        if (!can_match_processes(state.process, process)) {
            continue;
        }
        if (matched != nullptr) {
            matched = nullptr;
            break;
        }
        matched = &state;
    }
    if (matched != nullptr) {
        return matched->context;
    }
    for (const auto& [binding_key, pending] : pending_bindings_) {
        (void)binding_key;
        if (can_match_processes(pending.process, process)) {
            return pending.context;
        }
    }
    return {};
}

}  // namespace agent_edr
