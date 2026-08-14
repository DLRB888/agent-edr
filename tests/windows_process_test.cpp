#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <iostream>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#define NOMINMAX
#include <Windows.h>
#include <process.h>

#include "agent_edr/platform/binding_journal.hpp"
#include "agent_edr/platform/execution_broker.hpp"
#include "agent_edr/platform/sandbox_ipc_bridge.hpp"
#include "agent_edr/platform/windows_agent_runtime.hpp"
#include "agent_edr/platform/windows_identity.hpp"

using namespace std::chrono_literals;

namespace {

class RecordingBindingStore final : public agent_edr::BindingStore {
   public:
    explicit RecordingBindingStore(std::filesystem::path marker_directory)
        : marker_directory_(std::move(marker_directory)) {}

    void persist_binding(const agent_edr::RawEvent& binding) override {
        const auto marker = marker_directory_ / (binding.agent_context.tool_call_uid + ".marker");
        if (std::filesystem::exists(marker)) {
            ++ordering_violations_;
        }

        // Give the suspended child enough time to expose an ordering bug.
        std::this_thread::sleep_for(50ms);
        if (std::filesystem::exists(marker)) {
            ++ordering_violations_;
        }

        std::scoped_lock lock(mutex_);
        bindings_[binding.agent_context.tool_call_uid] = binding;
    }

    void persist_status(std::string_view execution_uid, std::string_view status,
                        std::string_view detail) override {
        (void)detail;
        std::scoped_lock lock(mutex_);
        statuses_.emplace_back(std::string(execution_uid) + ':' + std::string(status));
    }

    [[nodiscard]] int ordering_violations() const { return ordering_violations_.load(); }

    [[nodiscard]] std::size_t binding_count() const {
        std::scoped_lock lock(mutex_);
        return bindings_.size();
    }

   private:
    std::filesystem::path marker_directory_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, agent_edr::RawEvent> bindings_;
    std::vector<std::string> statuses_;
    std::atomic<int> ordering_violations_{};
};

class SuspendedProcess {
   public:
    explicit SuspendedProcess(std::wstring command_line) {
        command_line.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        if (!CreateProcessW(nullptr, command_line.data(), nullptr, nullptr, FALSE,
                            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr,
                            &startup, &information_)) {
            throw std::runtime_error("failed to create a suspended bridge test process");
        }
    }

    ~SuspendedProcess() {
        if (information_.hProcess != nullptr) {
            TerminateProcess(information_.hProcess, ERROR_PROCESS_ABORTED);
            WaitForSingleObject(information_.hProcess, 5'000);
            CloseHandle(information_.hProcess);
        }
        if (information_.hThread != nullptr) {
            CloseHandle(information_.hThread);
        }
    }

    SuspendedProcess(const SuspendedProcess&) = delete;
    SuspendedProcess& operator=(const SuspendedProcess&) = delete;

    [[nodiscard]] std::uint32_t pid() const noexcept { return information_.dwProcessId; }

   private:
    PROCESS_INFORMATION information_{};
};

std::wstring quote(const std::filesystem::path& path) { return L'"' + path.wstring() + L'"'; }

agent_edr::ExecutionRequest make_request(const std::filesystem::path& helper,
                                         const std::filesystem::path& marker, int index) {
    const auto suffix = std::to_string(index);
    return agent_edr::ExecutionRequest{
        agent_edr::AgentContext{
            "session-windows",
            "turn-windows",
            "message-" + suffix,
            "call-" + suffix,
            {},
            {},
            {},
        },
        "host-windows-test",
        "boot-windows-test",
        quote(helper) + L" " + quote(marker),
        marker.parent_path().wstring(),
    };
}

bool wait_for_file(const std::filesystem::path& path) {
    for (int attempt = 0; attempt < 250; ++attempt) {
        if (std::filesystem::exists(path)) {
            return true;
        }
        std::this_thread::sleep_for(20ms);
    }
    return false;
}

void test_binding_is_durable_before_resume(const std::filesystem::path& helper,
                                           const std::filesystem::path& directory) {
    const auto marker = directory / "call-0.marker";
    std::filesystem::remove(marker);
    const auto store = std::make_shared<RecordingBindingStore>(directory);
    agent_edr::ExecutionBroker broker(store);

    bool callback_observed = false;
    const auto result =
        broker.execute(make_request(helper, marker, 0), [&](const agent_edr::RawEvent& binding) {
            assert(!std::filesystem::exists(marker));
            assert(binding.agent_context.tool_call_uid == "call-0");
            callback_observed = true;
        });

    assert(result.pid != 0);
    assert(result.process_start_time_ms != 0);
    assert(!result.root_process_uid.empty());
    assert(store->binding_count() == 1);
    assert(store->ordering_violations() == 0);
    assert(callback_observed);
    assert(wait_for_file(marker));
}

void test_file_journal_order(const std::filesystem::path& helper,
                             const std::filesystem::path& directory) {
    const auto marker = directory / "call-20.marker";
    const auto journal = directory / "execution-bindings.jsonl";
    std::filesystem::remove(marker);
    std::filesystem::remove(journal);

    const auto store = std::make_shared<agent_edr::FileBindingStore>(journal);
    agent_edr::ExecutionBroker broker(store);
    auto request = make_request(helper, marker, 20);
    request.context.turn_uid.clear();
    request.context.message_uid.clear();
    request.context.conversation_request_uid = "workbuddy-request";
    request.context.context_status = "partial_missing_turn_and_message";
    const auto result = broker.execute(request);
    assert(result.binding_event.agent_context.tool_call_uid == "call-20");
    assert(wait_for_file(marker));

    std::ifstream input(journal, std::ios::binary);
    const std::string contents(std::istreambuf_iterator<char>(input), {});
    const auto binding = contents.find("binding_persisted");
    const auto resumed = contents.find("resumed");
    assert(binding != std::string::npos);
    assert(resumed != std::string::npos);
    assert(binding < resumed);
    assert(contents.find("call-20") != std::string::npos);
    assert(contents.find("workbuddy-request") != std::string::npos);
    assert(contents.find("partial_missing_turn_and_message") != std::string::npos);
}

void test_ten_concurrent_executions(const std::filesystem::path& helper,
                                    const std::filesystem::path& directory) {
    const auto store = std::make_shared<RecordingBindingStore>(directory);
    agent_edr::ExecutionBroker broker(store);
    std::vector<agent_edr::ExecutionResult> results(10);
    std::vector<std::thread> workers;

    for (int index = 0; index < 10; ++index) {
        const auto marker = directory / ("call-" + std::to_string(index) + ".marker");
        std::filesystem::remove(marker);
        workers.emplace_back([&, index, marker] {
            results[static_cast<std::size_t>(index)] =
                broker.execute(make_request(helper, marker, index));
        });
    }
    for (auto& worker : workers) {
        worker.join();
    }

    std::set<std::string> process_uids;
    for (int index = 0; index < 10; ++index) {
        const auto marker = directory / ("call-" + std::to_string(index) + ".marker");
        assert(wait_for_file(marker));
        process_uids.insert(results[static_cast<std::size_t>(index)].root_process_uid);
        assert(results[static_cast<std::size_t>(index)].binding_event.agent_context.tool_call_uid ==
               "call-" + std::to_string(index));
    }

    assert(process_uids.size() == 10);
    assert(store->binding_count() == 10);
    assert(store->ordering_violations() == 0);
}

void test_partial_workbuddy_context_can_create_bound_process(
    const std::filesystem::path& helper, const std::filesystem::path& directory) {
    const auto marker = directory / "workbuddy-partial.marker";
    std::filesystem::remove(marker);
    const auto store = std::make_shared<RecordingBindingStore>(directory);
    agent_edr::ExecutionBroker broker(store);
    auto request = make_request(helper, marker, 40);
    request.context.turn_uid.clear();
    request.context.message_uid.clear();
    request.context.conversation_request_uid = "workbuddy-request";
    request.context.context_status = "partial_missing_turn_and_message";

    const auto result = broker.execute(request);
    assert(result.binding_event.agent_context.tool_call_uid == "call-40");
    assert(result.binding_event.agent_context.turn_uid.empty());
    assert(result.binding_event.agent_context.message_uid.empty());
    assert(result.binding_event.agent_context.context_status == "partial_missing_turn_and_message");
    assert(wait_for_file(marker));
}

void set_environment(std::wstring_view name, std::wstring_view value) {
    assert(SetEnvironmentVariableW(std::wstring(name).c_str(), std::wstring(value).c_str()));
}

void clear_environment(std::wstring_view name) {
    assert(SetEnvironmentVariableW(std::wstring(name).c_str(), nullptr));
}

int run_proxy(const std::filesystem::path& proxy, const std::filesystem::path& marker,
              std::wstring_view requested_exit_code = {}) {
    // The MSVC spawn helpers join argv into a Windows command line. Quote path
    // arguments explicitly so a workspace such as "D:\Path With Spaces" remains
    // one argument when the proxy starts.
    std::vector<std::wstring> owned_arguments{quote(proxy), quote(marker)};
    if (!requested_exit_code.empty()) {
        owned_arguments.emplace_back(requested_exit_code);
    }
    std::vector<const wchar_t*> arguments;
    for (const auto& argument : owned_arguments) {
        arguments.push_back(argument.c_str());
    }
    arguments.push_back(nullptr);
    return static_cast<int>(_wspawnv(_P_WAIT, proxy.c_str(), arguments.data()));
}

void test_workbuddy_proxy_binds_waits_and_returns_real_exit_code(
    const std::filesystem::path& helper, const std::filesystem::path& proxy,
    const std::filesystem::path& directory) {
    const auto marker = directory / "workbuddy-proxy.marker";
    const auto journal = directory / "workbuddy-proxy-bindings.jsonl";
    const auto acknowledgements = directory / "workbuddy-proxy-acks";
    std::filesystem::remove(marker);
    std::filesystem::remove(journal);

    std::atomic<int> external_bindings{};
    agent_edr::RawEvent external_binding;
    std::mutex external_binding_mutex;
    agent_edr::BindingJournalWatcher watcher({journal, false, acknowledgements});
    watcher.start([&](const agent_edr::RawEvent& binding) {
        assert(!std::filesystem::exists(marker));
        std::scoped_lock lock(external_binding_mutex);
        external_binding = binding;
        ++external_bindings;
    });

    set_environment(L"AGENT_EDR_REAL_EXECUTABLE", helper.wstring());
    set_environment(L"AGENT_EDR_BINDING_JOURNAL", journal.wstring());
    set_environment(L"AGENT_EDR_BINDING_ACK_DIRECTORY", acknowledgements.wstring());
    set_environment(L"AGENT_EDR_DEVICE_UID", L"host-workbuddy-proxy-test");
    set_environment(L"AGENT_EDR_BOOT_UID", L"boot-workbuddy-proxy-test");
    assert(agent_edr::windows_device_uid() == "host-workbuddy-proxy-test");
    assert(agent_edr::windows_boot_uid() == "boot-workbuddy-proxy-test");
    set_environment(L"CODEBUDDY_SESSION_ID", L"session-workbuddy-proxy-test");
    set_environment(L"CODEBUDDY_TOOL_CALL_ID", L"call-workbuddy-proxy-test");
    set_environment(L"CODEBUDDY_CONVERSATION_REQUEST_ID", L"request-workbuddy-proxy-test");

    const auto proxy_exit = run_proxy(proxy, marker, L"23");
    if (proxy_exit != 23) {
        throw std::runtime_error("WorkBuddy proxy returned " + std::to_string(proxy_exit) +
                                 " instead of the real tool exit code 23");
    }
    assert(std::filesystem::exists(marker));
    for (int attempt = 0; attempt < 250 && external_bindings.load() == 0; ++attempt) {
        std::this_thread::sleep_for(20ms);
    }
    watcher.stop();
    assert(external_bindings.load() == 1);
    {
        std::scoped_lock lock(external_binding_mutex);
        assert(external_binding.agent_context.tool_call_uid == "call-workbuddy-proxy-test");
        assert(external_binding.object_process.pid != 0);
    }
    assert(watcher.health().bindings_emitted == 1);

    std::ifstream input(journal, std::ios::binary);
    const std::string contents(std::istreambuf_iterator<char>(input), {});
    const auto binding = contents.find("binding_persisted");
    const auto resumed = contents.find("\"status\":\"resumed\"");
    const auto exited = contents.find("\"status\":\"exited\"");
    assert(binding != std::string::npos);
    assert(resumed != std::string::npos);
    assert(exited != std::string::npos);
    assert(binding < resumed && resumed < exited);
    assert(contents.find("session-workbuddy-proxy-test") != std::string::npos);
    assert(contents.find("call-workbuddy-proxy-test") != std::string::npos);
    assert(contents.find("request-workbuddy-proxy-test") != std::string::npos);
    assert(contents.find("exit_code=23") != std::string::npos);

    const auto no_sensor_marker = directory / "workbuddy-proxy-no-sensor.marker";
    const auto no_sensor_acknowledgements = directory / "workbuddy-proxy-no-sensor-acks";
    std::filesystem::remove(no_sensor_marker);
    set_environment(L"CODEBUDDY_TOOL_CALL_ID", L"call-workbuddy-no-sensor");
    set_environment(L"AGENT_EDR_BINDING_ACK_DIRECTORY",
                    no_sensor_acknowledgements.wstring());
    const auto no_sensor_exit = run_proxy(proxy, no_sensor_marker);
    if (no_sensor_exit != 70) {
        throw std::runtime_error("proxy without a sensor returned " +
                                 std::to_string(no_sensor_exit) + " instead of 70");
    }
    assert(!std::filesystem::exists(no_sensor_marker));

    clear_environment(L"CODEBUDDY_SESSION_ID");
    clear_environment(L"CODEBUDDY_TOOL_CALL_ID");
    clear_environment(L"CODEBUDDY_CONVERSATION_REQUEST_ID");
    const auto rejected_exit = run_proxy(proxy, marker);
    if (rejected_exit != 78) {
        throw std::runtime_error("context-free proxy command returned " +
                                 std::to_string(rejected_exit) + " instead of 78");
    }

    set_environment(L"AGENT_EDR_REAL_EXECUTABLE", proxy.wstring());
    const auto recursive_exit = run_proxy(proxy, marker);
    if (recursive_exit != 64) {
        throw std::runtime_error("recursive proxy configuration returned " +
                                 std::to_string(recursive_exit) + " instead of 64");
    }
}

void test_binding_journal_watcher_observes_first_new_file_record(
    const std::filesystem::path& helper, const std::filesystem::path& directory) {
    const auto marker = directory / "binding-watcher.marker";
    const auto journal = directory / "binding-watcher.jsonl";
    std::filesystem::remove(marker);
    std::filesystem::remove(journal);

    std::atomic<int> observed{};
    agent_edr::RawEvent observed_binding;
    std::mutex observed_mutex;
    agent_edr::BindingJournalWatcher watcher({journal, false});
    watcher.start([&](const agent_edr::RawEvent& binding) {
        std::scoped_lock lock(observed_mutex);
        observed_binding = binding;
        ++observed;
    });

    const auto store = std::make_shared<agent_edr::FileBindingStore>(journal);
    agent_edr::ExecutionBroker broker(store);
    const auto result = broker.execute(make_request(helper, marker, 50));
    assert(wait_for_file(marker));
    for (int attempt = 0; attempt < 250 && observed.load() == 0; ++attempt) {
        std::this_thread::sleep_for(20ms);
    }
    watcher.stop();

    assert(observed.load() == 1);
    {
        std::scoped_lock lock(observed_mutex);
        assert(observed_binding.event_uid == result.binding_event.event_uid);
        assert(observed_binding.agent_context.tool_call_uid == "call-50");
        assert(observed_binding.object_process.pid == result.pid);
        assert(observed_binding.object_process.start_time_ms == result.process_start_time_ms);
    }
    const auto health = watcher.health();
    assert(health.bindings_emitted == 1);
    assert(health.parse_failures == 0);
    assert(health.callback_failures == 0);
}

void test_binding_journal_parser_uses_json_structure_not_text_search() {
    agent_edr::AgentContext context;
    context.session_uid = "session-\\\"tool_call_uid\\\":\\\"decoy\\\"";
    context.tool_call_uid = "real-call";
    context.execution_uid = "exec-parser";
    context.conversation_request_uid = "request\\with\\slashes";
    context.context_status = "partial_missing_turn_and_message";
    const agent_edr::RawEvent binding{
        agent_edr::RawEventKind::ExecutionBinding,
        "event-parser",
        12'345,
        "host-parser",
        "boot-parser",
        {},
        agent_edr::ProcessRef{77, 12'300, {}, "C:\\Program Files\\tool.exe"},
        {},
        {},
        context,
    };

    const auto parsed =
        agent_edr::parse_execution_binding(agent_edr::serialize_execution_binding(binding));
    assert(parsed.has_value());
    assert(parsed->agent_context.session_uid == context.session_uid);
    assert(parsed->agent_context.tool_call_uid == "real-call");
    assert(parsed->agent_context.conversation_request_uid == context.conversation_request_uid);
    assert(parsed->object_process.image == binding.object_process.image);

    const auto status = agent_edr::serialize_execution_status(12'346, "exec-parser", "exited",
                                                              "exit_code=0");
    assert(!agent_edr::parse_execution_binding(status).has_value());

    bool duplicate_rejected = false;
    try {
        (void)agent_edr::parse_execution_binding(
            "{\"record_type\":\"execution_binding\",\"record_type\":\"execution_status\"}");
    } catch (const std::invalid_argument&) {
        duplicate_rejected = true;
    }
    assert(duplicate_rejected);
}

void test_sandbox_ipc_bridge_resolves_real_windows_process_identity(
    const std::filesystem::path& helper, const std::filesystem::path& directory) {
    const auto marker = directory / "sandbox-bridge.marker";
    std::filesystem::remove(marker);
    SuspendedProcess process(quote(helper) + L" " + quote(marker));

    std::optional<agent_edr::RawEvent> binding;
    agent_edr::SandboxIpcAttributionBridge bridge(
        {"host-sandbox-bridge", "boot-sandbox-bridge"},
        [&](const agent_edr::RawEvent& observed) { binding = observed; });
    bridge.observe_client_message(R"json({
        "sessionId":"bridge-session",
        "messageId":"ts-msg-bridge",
        "command":"RunExecutable",
        "data":{"env":{
            "CODEBUDDY_SESSION_ID":"bridge-session",
            "CODEBUDDY_TOOL_CALL_ID":"bridge-call",
            "SECRET_TOKEN":"not-retained"
        }}
    })json",
                                  30'000);
    const auto response =
        "{\"sessionId\":\"bridge-session\",\"messageId\":\"ts-msg-bridge\","
        "\"command\":\"RunExecutable\",\"data\":{\"processId\":\"process-bridge\","
        "\"pid\":" +
        std::to_string(process.pid()) + "},\"success\":true}";
    bridge.observe_server_message(response, 30'010);

    assert(binding.has_value());
    assert(binding->agent_context.tool_call_uid == "bridge-call");
    assert(binding->object_process.pid == process.pid());
    assert(binding->object_process.start_time_ms != 0);
    assert(binding->object_process.image.find("agent-edr-marker-helper.exe") != std::string::npos);
    const auto health = bridge.health();
    assert(health.bindings_emitted == 1);
    assert(health.process_identity_failures == 0);
    assert(health.correlation.bindings_created == 1);
}

void test_runtime_exposes_framework_capabilities(const std::filesystem::path& directory) {
    agent_edr::WindowsAgentRuntime runtime({
        "host-runtime-contract",
        "boot-runtime-contract",
        directory / "runtime-contract.jsonl",
    });
    const auto snapshot = runtime.snapshot();
    assert(!snapshot.runtime.running);
    assert(!snapshot.runtime.ready);

    const auto find_capability = [&](std::string_view uid) {
        return std::find_if(snapshot.runtime.capabilities.begin(),
                            snapshot.runtime.capabilities.end(),
                            [&](const auto& capability) { return capability.uid == uid; });
    };
    const auto process = find_capability("process_events");
    const auto threat = find_capability("threat_intelligence");
    const auto file = find_capability("file_events");
    assert(process != snapshot.runtime.capabilities.end());
    assert(process->required);
    assert(threat != snapshot.runtime.capabilities.end());
    assert(threat->state == agent_edr::CapabilityState::Disabled);
    assert(file != snapshot.runtime.capabilities.end());
    assert(file->state == agent_edr::CapabilityState::Planned);

    bool execute_before_start_rejected = false;
    try {
        (void)runtime.execute({});
    } catch (const std::logic_error&) {
        execute_before_start_rejected = true;
    }
    assert(execute_before_start_rejected);

    bool invalid_ti_contract_rejected = false;
    try {
        agent_edr::WindowsAgentConfig invalid;
        invalid.device_uid = "host-invalid-ti";
        invalid.boot_uid = "boot-invalid-ti";
        invalid.binding_journal = directory / "invalid-ti.jsonl";
        invalid.require_threat_intelligence = true;
        agent_edr::WindowsAgentRuntime invalid_runtime(std::move(invalid));
    } catch (const std::invalid_argument&) {
        invalid_ti_contract_rejected = true;
    }
    assert(invalid_ti_contract_rejected);
}

}  // namespace

int wmain(int argument_count, wchar_t* arguments[]) {
    if (argument_count != 4) {
        return 2;
    }
    const std::filesystem::path helper(arguments[1]);
    const std::filesystem::path directory(arguments[2]);
    const std::filesystem::path proxy(arguments[3]);
    std::filesystem::create_directories(directory);

    try {
        test_binding_is_durable_before_resume(helper, directory);
        test_file_journal_order(helper, directory);
        test_ten_concurrent_executions(helper, directory);
        test_partial_workbuddy_context_can_create_bound_process(helper, directory);
        test_workbuddy_proxy_binds_waits_and_returns_real_exit_code(helper, proxy, directory);
        test_binding_journal_watcher_observes_first_new_file_record(helper, directory);
        test_binding_journal_parser_uses_json_structure_not_text_search();
        test_sandbox_ipc_bridge_resolves_real_windows_process_identity(helper, directory);
        test_runtime_exposes_framework_capabilities(directory);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Windows process test failed: " << error.what() << '\n';
        return 1;
    }
}
