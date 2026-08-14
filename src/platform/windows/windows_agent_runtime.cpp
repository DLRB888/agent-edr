#include "agent_edr/platform/windows_agent_runtime.hpp"

#include <memory>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace agent_edr {
namespace {

CapabilityStatus etw_capability(std::string uid, bool enabled, bool required,
                                bool runtime_running, const EtwCollectorHealth& health,
                                std::string_view start_failure = {}) {
    CapabilityStatus result{std::move(uid), CapabilityState::Disabled, required,
                            health.last_error, health.status};
    if (!enabled) {
        result.detail = "not enabled by configuration";
        return result;
    }
    if (!start_failure.empty()) {
        result.state = CapabilityState::Blocked;
        result.detail = std::string(start_failure);
        return result;
    }
    if (health.last_error != 0) {
        result.state = CapabilityState::Blocked;
        return result;
    }
    if (health.running) {
        result.state = health.status == "running_event_log_capture_delayed"
                           ? CapabilityState::Degraded
                           : CapabilityState::Available;
        return result;
    }
    if (health.status == "stopped_event_log_capture_no_provider_events") {
        result.state = CapabilityState::Blocked;
        return result;
    }
    result.state = runtime_running ? CapabilityState::Starting : CapabilityState::Stopped;
    return result;
}

CapabilityStatus binding_capability(bool enabled, bool runtime_running,
                                    const BindingJournalHealth& health) {
    CapabilityStatus result{"binding_journal", CapabilityState::Disabled, enabled,
                            health.last_error, health.status};
    if (!enabled) {
        result.detail = "in-process broker binding only";
    } else if (health.last_error != 0 || health.parse_failures != 0 ||
               health.callback_failures != 0) {
        result.state = CapabilityState::Blocked;
    } else if (health.running) {
        result.state = CapabilityState::Available;
    } else {
        result.state = runtime_running ? CapabilityState::Starting : CapabilityState::Stopped;
    }
    return result;
}

CapabilityStatus planned(std::string uid) {
    return CapabilityStatus{std::move(uid), CapabilityState::Planned, false, 0,
                            "interface boundary only; implementation not started"};
}

}  // namespace

WindowsAgentRuntime::WindowsAgentRuntime(WindowsAgentConfig config)
    : config_(std::move(config)),
      binding_store_(std::make_shared<FileBindingStore>(config_.binding_journal)),
      broker_(binding_store_),
      collector_(EtwCollectorConfig{config_.device_uid, config_.boot_uid}) {
    if (config_.device_uid.empty() || config_.boot_uid.empty()) {
        throw std::invalid_argument("WindowsAgentRuntime requires device and boot UIDs");
    }
    if (config_.require_threat_intelligence && !config_.enable_threat_intelligence) {
        throw std::invalid_argument(
            "required Threat Intelligence capability must also be enabled");
    }
    if (config_.enable_threat_intelligence) {
        threat_intelligence_ = std::make_unique<ThreatIntelligenceCollector>(
            EtwCollectorConfig{config_.device_uid, config_.boot_uid});
    }
    if (config_.watch_binding_journal) {
        binding_journal_watcher_ = std::make_unique<BindingJournalWatcher>(
            BindingJournalWatcherConfig{config_.binding_journal,
                                        config_.replay_existing_bindings,
                                        config_.binding_acknowledgement_directory});
    }
}

WindowsAgentRuntime::~WindowsAgentRuntime() { stop(); }

void WindowsAgentRuntime::start() {
    const auto ingest = [this](const RawEvent& event) {
        std::scoped_lock lock(mutex_);
        pipeline_.ingest(event);
    };
    {
        std::scoped_lock lock(mutex_);
        if (running_) {
            throw std::logic_error("WindowsAgentRuntime is already running");
        }
        threat_intelligence_start_failure_.clear();
    }
    try {
        if (binding_journal_watcher_) {
            binding_journal_watcher_->start(ingest);
        }
        collector_.start(ingest);
        if (threat_intelligence_) {
            try {
                threat_intelligence_->start(ingest);
            } catch (const std::exception& error) {
                threat_intelligence_->stop();
                {
                    std::scoped_lock lock(mutex_);
                    threat_intelligence_start_failure_ = error.what();
                }
                if (config_.require_threat_intelligence) {
                    throw;
                }
            }
        }
        {
            std::scoped_lock lock(mutex_);
            running_ = true;
        }
    } catch (...) {
        if (threat_intelligence_) {
            threat_intelligence_->stop();
        }
        collector_.stop();
        if (binding_journal_watcher_) {
            binding_journal_watcher_->stop();
        }
        {
            std::scoped_lock lock(mutex_);
            running_ = false;
        }
        throw;
    }
}

void WindowsAgentRuntime::stop() {
    if (binding_journal_watcher_) {
        binding_journal_watcher_->stop();
    }
    if (threat_intelligence_) {
        threat_intelligence_->stop();
    }
    collector_.stop();
    {
        std::scoped_lock lock(mutex_);
        running_ = false;
    }
}

ExecutionResult WindowsAgentRuntime::execute(ExecutionRequest request) {
    {
        std::scoped_lock lock(mutex_);
        if (!running_) {
            throw std::logic_error("WindowsAgentRuntime must be started before execute");
        }
    }
    request.device_uid = config_.device_uid;
    request.boot_uid = config_.boot_uid;
    return broker_.execute(request, [this](const RawEvent& binding) {
        // This callback runs after durable persistence and before ResumeThread.
        // Therefore a fast tool cannot emit telemetry before its context exists.
        std::scoped_lock lock(mutex_);
        pipeline_.ingest(binding);
    });
}

AgentAuditSnapshot WindowsAgentRuntime::snapshot() const {
    const auto process_health = collector_.health();
    const auto threat_health =
        threat_intelligence_ ? threat_intelligence_->health() : EtwCollectorHealth{};
    const auto binding_health = binding_journal_watcher_ ? binding_journal_watcher_->health()
                                                         : BindingJournalHealth{};
    std::scoped_lock lock(mutex_);
    AgentRuntimeHealth runtime_health;
    runtime_health.running = running_;
    runtime_health.capabilities.push_back(CapabilityStatus{
        "execution_broker", running_ ? CapabilityState::Available : CapabilityState::Stopped,
        true, 0, "suspended create and durable binding before resume"});
    runtime_health.capabilities.push_back(
        etw_capability("process_events", true, true, running_, process_health));
    runtime_health.capabilities.push_back(
        binding_capability(config_.watch_binding_journal, running_, binding_health));
    runtime_health.capabilities.push_back(etw_capability(
        "threat_intelligence", config_.enable_threat_intelligence,
        config_.require_threat_intelligence, running_, threat_health,
        threat_intelligence_start_failure_));
    runtime_health.capabilities.push_back(planned("file_events"));
    runtime_health.capabilities.push_back(planned("network_events"));
    runtime_health.capabilities.push_back(planned("persistence"));
    runtime_health.capabilities.push_back(planned("response"));

    runtime_health.ready = running_;
    for (const auto& capability : runtime_health.capabilities) {
        if (capability.required && capability.state != CapabilityState::Available) {
            runtime_health.ready = false;
        }
    }

    return AgentAuditSnapshot{
        pipeline_.events(),
        pipeline_.findings(),
        pipeline_.graph(),
        process_health,
        threat_health,
        binding_health,
        std::move(runtime_health),
    };
}

}  // namespace agent_edr
