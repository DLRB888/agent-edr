#include "agent_edr/core/pipeline.hpp"

#include <iterator>

namespace agent_edr {
namespace {

constexpr std::size_t kMaximumPendingAttributionEvents = 4'096;

bool needs_agent_attribution(RawEventKind kind) {
    switch (kind) {
        case RawEventKind::RemoteAllocate:
        case RawEventKind::RemoteWrite:
        case RawEventKind::TransferExecution:
        case RawEventKind::FileWrite:
        case RawEventKind::NetworkConnect:
        case RawEventKind::DnsQuery:
        case RawEventKind::ServiceCreate:
            return true;
        case RawEventKind::ExecutionBinding:
        case RawEventKind::ProcessStart:
        case RawEventKind::ProcessStop:
            return false;
    }
    return false;
}

}  // namespace

Pipeline::Pipeline() : normalizer_(resolver_) {}

void Pipeline::ingest(const RawEvent& raw) {
    // The creating process can deliver a Binding callback while a privileged
    // sensor reads the same durable journal. Event UID de-duplication keeps
    // that reliable dual path from creating two graph edges or Findings.
    if (!raw.event_uid.empty() &&
        (seen_event_uids_.contains(raw.event_uid) ||
         pending_event_uids_.contains(raw.event_uid))) {
        return;
    }

    if (needs_agent_attribution(raw.kind) &&
        resolver_.context_for_process(raw, raw.actor_process).empty()) {
        if (!raw.event_uid.empty()) {
            pending_event_uids_.insert(raw.event_uid);
        }
        pending_attribution_events_.push_back(raw);
        if (pending_attribution_events_.size() > kMaximumPendingAttributionEvents) {
            auto oldest = std::move(pending_attribution_events_.front());
            pending_attribution_events_.pop_front();
            pending_event_uids_.erase(oldest.event_uid);
            ingest_ready(oldest);
        }
        return;
    }

    ingest_ready(raw);
    if (raw.kind == RawEventKind::ExecutionBinding) {
        replay_attributed_events();
    }
}

void Pipeline::ingest_ready(const RawEvent& raw) {
    if (!raw.event_uid.empty() && !seen_event_uids_.insert(raw.event_uid).second) {
        return;
    }
    if (raw.kind == RawEventKind::ExecutionBinding) {
        resolver_.bind_execution(raw);
    } else if (raw.kind == RawEventKind::ProcessStart) {
        resolver_.observe_process_start(raw);
    } else if (raw.kind == RawEventKind::ProcessStop) {
        resolver_.observe_process_stop(raw);
    }

    auto event = normalizer_.normalize(raw);
    graph_builder_.ingest(event);

    auto new_findings = detection_engine_.evaluate(event);
    findings_.insert(findings_.end(), std::make_move_iterator(new_findings.begin()),
                     std::make_move_iterator(new_findings.end()));
    events_.push_back(std::move(event));
}

void Pipeline::replay_attributed_events() {
    auto event = pending_attribution_events_.begin();
    while (event != pending_attribution_events_.end()) {
        if (resolver_.context_for_process(*event, event->actor_process).empty()) {
            ++event;
            continue;
        }
        auto attributed = std::move(*event);
        event = pending_attribution_events_.erase(event);
        pending_event_uids_.erase(attributed.event_uid);
        ingest_ready(attributed);
    }
}

}  // namespace agent_edr
