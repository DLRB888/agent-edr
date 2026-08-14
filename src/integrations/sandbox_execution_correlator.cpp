#include "agent_edr/integrations/sandbox_execution_correlator.hpp"

#include <stdexcept>
#include <string>
#include <utility>

#include "agent_edr/core/uid.hpp"

namespace agent_edr {
namespace {

constexpr std::size_t kMaximumPendingRequests = 4'096;

std::string execution_uid_for_request(const SandboxRunRequest& request) {
    const auto material = request.device_uid + '|' + request.boot_uid + '|' +
                          request.session_uid + '|' + request.message_id + '|' +
                          std::to_string(request.time_ms);
    return stable_uid("exec", material);
}

}  // namespace

void SandboxExecutionCorrelator::observe_request(const SandboxRunRequest& request) {
    if (request.message_id.empty() || request.session_uid.empty() || request.device_uid.empty() ||
        request.boot_uid.empty() || request.time_ms == 0) {
        throw std::invalid_argument("sandbox RunExecutable request is missing an identity field");
    }

    auto context = workbuddy_context_from_environment(request.agent_environment);
    if (context.session_uid != request.session_uid) {
        throw std::invalid_argument(
            "sandbox IPC session does not match CODEBUDDY_SESSION_ID");
    }
    context.execution_uid = execution_uid_for_request(request);

    std::scoped_lock lock(mutex_);
    if (pending_.contains(request.message_id)) {
        ++health_.duplicate_requests;
        throw std::invalid_argument("duplicate sandbox RunExecutable message ID");
    }
    if (pending_.size() >= kMaximumPendingRequests) {
        throw std::runtime_error("sandbox RunExecutable correlation queue is full");
    }
    pending_.emplace(request.message_id,
                     PendingRequest{
                         std::move(context),
                         request.session_uid,
                         request.device_uid,
                         request.boot_uid,
                         request.time_ms,
                     });
    ++health_.requests_observed;
    health_.pending_requests = pending_.size();
}

std::optional<RawEvent> SandboxExecutionCorrelator::observe_response(
    const SandboxRunResponse& response) {
    if (response.message_id.empty() || response.session_uid.empty() || response.time_ms == 0) {
        throw std::invalid_argument("sandbox RunExecutable response is missing an identity field");
    }
    std::scoped_lock lock(mutex_);
    const auto found = pending_.find(response.message_id);
    if (found == pending_.end()) {
        ++health_.orphan_responses;
        return std::nullopt;
    }
    if (found->second.session_uid != response.session_uid) {
        ++health_.session_mismatches;
        return std::nullopt;
    }

    auto pending = std::move(found->second);
    pending_.erase(found);
    health_.pending_requests = pending_.size();
    if (!response.success) {
        ++health_.failed_responses;
        return std::nullopt;
    }
    if (response.process.pid == 0 || response.process.start_time_ms == 0) {
        ++health_.unobservable_processes;
        return std::nullopt;
    }

    const auto event_material = pending.context.execution_uid + '|' +
                                std::to_string(response.process.pid) + '|' +
                                std::to_string(response.process.start_time_ms);
    ++health_.bindings_created;
    return RawEvent{
        RawEventKind::ExecutionBinding,
        stable_uid("event", event_material),
        response.time_ms,
        std::move(pending.device_uid),
        std::move(pending.boot_uid),
        {},
        response.process,
        {},
        {},
        std::move(pending.context),
        {},
    };
}

void SandboxExecutionCorrelator::expire_before(std::uint64_t oldest_allowed_time_ms) {
    std::scoped_lock lock(mutex_);
    for (auto request = pending_.begin(); request != pending_.end();) {
        if (request->second.time_ms >= oldest_allowed_time_ms) {
            ++request;
            continue;
        }
        request = pending_.erase(request);
        ++health_.expired_requests;
    }
    health_.pending_requests = pending_.size();
}

SandboxCorrelationHealth SandboxExecutionCorrelator::health() const {
    std::scoped_lock lock(mutex_);
    auto snapshot = health_;
    snapshot.pending_requests = pending_.size();
    return snapshot;
}

}  // namespace agent_edr
