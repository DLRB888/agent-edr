#pragma once

#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

#include "agent_edr/core/pipeline.hpp"
#include "agent_edr/domain/capabilities.hpp"
#include "agent_edr/platform/binding_journal.hpp"
#include "agent_edr/platform/etw_collector.hpp"
#include "agent_edr/platform/execution_broker.hpp"
#include "agent_edr/platform/threat_intelligence_collector.hpp"

namespace agent_edr {

struct WindowsAgentConfig {
    std::string device_uid;
    std::string boot_uid;
    std::filesystem::path binding_journal;
    bool enable_threat_intelligence{};
    bool watch_binding_journal{};
    bool replay_existing_bindings{true};
    std::filesystem::path binding_acknowledgement_directory;
    // TI is optional because production access normally requires a protected
    // service. Set this only in a deployment that has provisioned that boundary.
    bool require_threat_intelligence{};
};

struct AgentAuditSnapshot {
    std::vector<OcsfEvent> events;
    std::vector<Finding> findings;
    GraphSnapshot graph;
    EtwCollectorHealth collector;
    EtwCollectorHealth threat_intelligence;
    BindingJournalHealth binding_journal;
    AgentRuntimeHealth runtime;
};

// The narrow integration point for WorkBuddy or another Agent Runtime.
// The caller supplies Agent context; this class owns the Windows execution and
// observation boundary and returns evidence that can be reviewed later.
class WindowsAgentRuntime {
   public:
    explicit WindowsAgentRuntime(WindowsAgentConfig config);
    ~WindowsAgentRuntime();

    WindowsAgentRuntime(const WindowsAgentRuntime&) = delete;
    WindowsAgentRuntime& operator=(const WindowsAgentRuntime&) = delete;

    void start();
    void stop();
    [[nodiscard]] ExecutionResult execute(ExecutionRequest request);
    [[nodiscard]] AgentAuditSnapshot snapshot() const;

   private:
    WindowsAgentConfig config_;
    std::shared_ptr<FileBindingStore> binding_store_;
    ExecutionBroker broker_;
    EtwCollector collector_;
    std::unique_ptr<ThreatIntelligenceCollector> threat_intelligence_;
    std::unique_ptr<BindingJournalWatcher> binding_journal_watcher_;
    mutable std::mutex mutex_;
    Pipeline pipeline_;
    bool running_{};
    std::string threat_intelligence_start_failure_;
};

}  // namespace agent_edr
