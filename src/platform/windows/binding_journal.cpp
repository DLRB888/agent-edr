#include "agent_edr/platform/binding_journal.hpp"

#define NOMINMAX
#include <Windows.h>

#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>

using namespace std::chrono_literals;

namespace agent_edr {
namespace {

std::string json_escape(std::string_view value) {
    std::ostringstream output;
    for (const unsigned char character : value) {
        switch (character) {
            case '\\':
                output << "\\\\";
                break;
            case '"':
                output << "\\\"";
                break;
            case '\n':
                output << "\\n";
                break;
            case '\r':
                output << "\\r";
                break;
            case '\t':
                output << "\\t";
                break;
            default:
                if (character < 0x20) {
                    output << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                           << static_cast<int>(character) << std::dec;
                } else {
                    output << static_cast<char>(character);
                }
        }
    }
    return output.str();
}

unsigned int hex_digit(char value) {
    if (value >= '0' && value <= '9') {
        return static_cast<unsigned int>(value - '0');
    }
    if (value >= 'a' && value <= 'f') {
        return static_cast<unsigned int>(value - 'a' + 10);
    }
    if (value >= 'A' && value <= 'F') {
        return static_cast<unsigned int>(value - 'A' + 10);
    }
    throw std::invalid_argument("binding journal contains an invalid Unicode escape");
}

void append_utf8(std::string& output, std::uint32_t code_point) {
    if (code_point <= 0x7f) {
        output.push_back(static_cast<char>(code_point));
    } else if (code_point <= 0x7ff) {
        output.push_back(static_cast<char>(0xc0 | (code_point >> 6)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
    } else {
        if (code_point >= 0xd800 && code_point <= 0xdfff) {
            throw std::invalid_argument("binding journal contains an unsupported surrogate");
        }
        output.push_back(static_cast<char>(0xe0 | (code_point >> 12)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
    }
}

void skip_whitespace(std::string_view record, std::size_t& offset) {
    while (offset < record.size() &&
           (record[offset] == ' ' || record[offset] == '\t' || record[offset] == '\r' ||
            record[offset] == '\n')) {
        ++offset;
    }
}

std::string parse_json_string(std::string_view record, std::size_t& offset) {
    if (offset >= record.size() || record[offset] != '"') {
        throw std::invalid_argument("binding journal expected a JSON string");
    }
    ++offset;

    std::string value;
    while (offset < record.size()) {
        const auto character = record[offset++];
        if (character == '"') {
            return value;
        }
        if (character != '\\') {
            value.push_back(character);
            continue;
        }
        if (offset >= record.size()) {
            break;
        }
        const auto escaped = record[offset++];
        switch (escaped) {
            case '"':
            case '\\':
            case '/':
                value.push_back(escaped);
                break;
            case 'n':
                value.push_back('\n');
                break;
            case 'r':
                value.push_back('\r');
                break;
            case 't':
                value.push_back('\t');
                break;
            case 'b':
                value.push_back('\b');
                break;
            case 'f':
                value.push_back('\f');
                break;
            case 'u': {
                if (offset + 4 > record.size()) {
                    throw std::invalid_argument("binding journal has a short Unicode escape");
                }
                std::uint32_t code_point = 0;
                for (int digit = 0; digit < 4; ++digit) {
                    code_point = (code_point << 4) | hex_digit(record[offset++]);
                }
                append_utf8(value, code_point);
                break;
            }
            default:
                throw std::invalid_argument("binding journal has an invalid string escape");
        }
    }
    throw std::invalid_argument("binding journal has an unterminated string");
}

struct FlatJsonObject {
    std::unordered_map<std::string, std::string> strings;
    std::unordered_map<std::string, std::string> integers;
};

FlatJsonObject parse_flat_json_object(std::string_view record) {
    FlatJsonObject object;
    std::size_t offset = 0;
    skip_whitespace(record, offset);
    if (offset >= record.size() || record[offset++] != '{') {
        throw std::invalid_argument("binding journal record is not a JSON object");
    }

    for (;;) {
        skip_whitespace(record, offset);
        if (offset < record.size() && record[offset] == '}') {
            ++offset;
            break;
        }
        auto key = parse_json_string(record, offset);
        skip_whitespace(record, offset);
        if (offset >= record.size() || record[offset++] != ':') {
            throw std::invalid_argument("binding journal field is missing a colon");
        }
        skip_whitespace(record, offset);

        const bool is_string = offset < record.size() && record[offset] == '"';
        std::string value;
        if (is_string) {
            value = parse_json_string(record, offset);
        } else {
            const auto start = offset;
            while (offset < record.size() && record[offset] >= '0' && record[offset] <= '9') {
                ++offset;
            }
            if (start == offset) {
                throw std::invalid_argument("binding journal contains a non-scalar value");
            }
            value.assign(record.substr(start, offset - start));
        }

        if (object.strings.contains(key) || object.integers.contains(key)) {
            throw std::invalid_argument("binding journal contains a duplicate field: " + key);
        }
        if (is_string) {
            object.strings.emplace(std::move(key), std::move(value));
        } else {
            object.integers.emplace(std::move(key), std::move(value));
        }

        skip_whitespace(record, offset);
        if (offset >= record.size()) {
            throw std::invalid_argument("binding journal object is incomplete");
        }
        if (record[offset] == ',') {
            ++offset;
            auto next = offset;
            skip_whitespace(record, next);
            if (next >= record.size() || record[next] == '}') {
                throw std::invalid_argument("binding journal contains a trailing comma");
            }
            continue;
        }
        if (record[offset] == '}') {
            ++offset;
            break;
        }
        throw std::invalid_argument("binding journal expected a comma or closing brace");
    }

    skip_whitespace(record, offset);
    if (offset != record.size()) {
        throw std::invalid_argument("binding journal has data after the JSON object");
    }
    return object;
}

const std::string& string_field(const FlatJsonObject& object, std::string_view name) {
    const auto found = object.strings.find(std::string(name));
    if (found == object.strings.end()) {
        throw std::invalid_argument("binding journal string field is missing: " +
                                    std::string(name));
    }
    return found->second;
}

template <typename Integer>
Integer integer_field(const FlatJsonObject& object, std::string_view name) {
    const auto found = object.integers.find(std::string(name));
    if (found == object.integers.end()) {
        throw std::invalid_argument("binding journal integer field is missing: " +
                                    std::string(name));
    }
    Integer value{};
    const auto result = std::from_chars(found->second.data(),
                                        found->second.data() + found->second.size(), value);
    if (result.ec != std::errc{} || result.ptr != found->second.data() + found->second.size()) {
        throw std::invalid_argument("binding journal field is not an integer: " +
                                    std::string(name));
    }
    return value;
}

class UniqueFile {
   public:
    explicit UniqueFile(HANDLE handle) : handle_(handle) {}
    ~UniqueFile() {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    UniqueFile(const UniqueFile&) = delete;
    UniqueFile& operator=(const UniqueFile&) = delete;

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] explicit operator bool() const noexcept {
        return handle_ != INVALID_HANDLE_VALUE;
    }

   private:
    HANDLE handle_{INVALID_HANDLE_VALUE};
};

std::filesystem::path acknowledgement_path(const std::filesystem::path& directory,
                                           std::string_view execution_uid) {
    return directory / (std::string(execution_uid) + ".ack");
}

void write_acknowledgement(const std::filesystem::path& directory, const RawEvent& binding) {
    if (directory.empty()) {
        return;
    }
    std::filesystem::create_directories(directory);
    const auto path = acknowledgement_path(directory, binding.agent_context.execution_uid);
    const UniqueFile file(CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                      CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) {
        throw std::runtime_error("failed to create a Binding acknowledgement");
    }
    const auto expected = static_cast<DWORD>(binding.event_uid.size());
    DWORD written = 0;
    if (!WriteFile(file.get(), binding.event_uid.data(),
                   expected, &written, nullptr) ||
        written != expected || !FlushFileBuffers(file.get())) {
        throw std::runtime_error("failed to persist a Binding acknowledgement");
    }
}

}  // namespace

std::string serialize_execution_binding(const RawEvent& binding) {
    std::ostringstream line;
    line << "{\"record_type\":\"execution_binding\",\"event_uid\":\""
         << json_escape(binding.event_uid) << "\",\"time_ms\":" << binding.time_ms
         << ",\"device_uid\":\"" << json_escape(binding.device_uid) << "\",\"boot_uid\":\""
         << json_escape(binding.boot_uid) << "\",\"session_uid\":\""
         << json_escape(binding.agent_context.session_uid) << "\",\"turn_uid\":\""
         << json_escape(binding.agent_context.turn_uid) << "\",\"message_uid\":\""
         << json_escape(binding.agent_context.message_uid) << "\",\"tool_call_uid\":\""
         << json_escape(binding.agent_context.tool_call_uid) << "\",\"execution_uid\":\""
         << json_escape(binding.agent_context.execution_uid)
         << "\",\"conversation_request_uid\":\""
         << json_escape(binding.agent_context.conversation_request_uid)
         << "\",\"context_status\":\"" << json_escape(binding.agent_context.context_status)
         << "\",\"pid\":" << binding.object_process.pid
         << ",\"process_start_time_ms\":" << binding.object_process.start_time_ms
         << ",\"image\":\"" << json_escape(binding.object_process.image)
         << "\",\"status\":\"binding_persisted\"}";
    return line.str();
}

std::string serialize_execution_status(std::uint64_t time_ms, std::string_view execution_uid,
                                       std::string_view status, std::string_view detail) {
    std::ostringstream line;
    line << "{\"record_type\":\"execution_status\",\"time_ms\":" << time_ms
         << ",\"execution_uid\":\"" << json_escape(execution_uid) << "\",\"status\":\""
         << json_escape(status) << "\",\"detail\":\"" << json_escape(detail) << "\"}";
    return line.str();
}

std::optional<RawEvent> parse_execution_binding(std::string_view record) {
    const auto object = parse_flat_json_object(record);
    if (string_field(object, "record_type") != "execution_binding") {
        return std::nullopt;
    }

    AgentContext context;
    context.session_uid = string_field(object, "session_uid");
    context.turn_uid = string_field(object, "turn_uid");
    context.message_uid = string_field(object, "message_uid");
    context.tool_call_uid = string_field(object, "tool_call_uid");
    context.execution_uid = string_field(object, "execution_uid");
    context.conversation_request_uid = string_field(object, "conversation_request_uid");
    context.context_status = string_field(object, "context_status");

    return RawEvent{
        RawEventKind::ExecutionBinding,
        string_field(object, "event_uid"),
        integer_field<std::uint64_t>(object, "time_ms"),
        string_field(object, "device_uid"),
        string_field(object, "boot_uid"),
        {},
        ProcessRef{
            integer_field<std::uint32_t>(object, "pid"),
            integer_field<std::uint64_t>(object, "process_start_time_ms"),
            {},
            string_field(object, "image"),
        },
        {},
        {},
        std::move(context),
        {},
    };
}

class BindingJournalWatcher::Impl {
   public:
    explicit Impl(BindingJournalWatcherConfig config) : config_(std::move(config)) {
        if (config_.path.empty()) {
            throw std::invalid_argument("binding journal watcher requires a path");
        }
    }

    ~Impl() { stop(); }

    void start(EventCallback callback) {
        if (!callback) {
            throw std::invalid_argument("binding journal watcher requires a callback");
        }
        std::scoped_lock lock(mutex_);
        if (health_.running) {
            throw std::logic_error("binding journal watcher is already running");
        }
        callback_ = std::move(callback);
        stop_requested_.store(false);
        health_ = BindingJournalHealth{true, 0, 0, 0, 0, 0, "starting"};
        std::uint64_t initial_offset = 0;
        if (!config_.replay_existing) {
            std::error_code error;
            if (std::filesystem::exists(config_.path, error)) {
                initial_offset = std::filesystem::file_size(config_.path, error);
                if (error) {
                    initial_offset = 0;
                }
            }
        }
        worker_ = std::thread([this, initial_offset] { run(initial_offset); });
    }

    void stop() {
        stop_requested_.store(true);
        if (worker_.joinable()) {
            worker_.join();
        }
        std::scoped_lock lock(mutex_);
        if (health_.running) {
            health_.running = false;
            health_.status = "stopped";
        }
    }

    [[nodiscard]] BindingJournalHealth health() const {
        std::scoped_lock lock(mutex_);
        return health_;
    }

   private:
    void set_status(std::string status, DWORD error = ERROR_SUCCESS) {
        std::scoped_lock lock(mutex_);
        health_.status = std::move(status);
        health_.last_error = error;
    }

    void process_record(std::string_view record) {
        {
            std::scoped_lock lock(mutex_);
            ++health_.records_read;
        }
        try {
            const auto binding = parse_execution_binding(record);
            if (!binding) {
                return;
            }
            try {
                callback_(*binding);
                write_acknowledgement(config_.acknowledgement_directory, *binding);
                std::scoped_lock lock(mutex_);
                ++health_.bindings_emitted;
            } catch (...) {
                std::scoped_lock lock(mutex_);
                ++health_.callback_failures;
                health_.status = "callback_failed";
            }
        } catch (...) {
            std::scoped_lock lock(mutex_);
            ++health_.parse_failures;
            health_.status = "parse_failed";
        }
    }

    void run(std::uint64_t offset) {
        std::string pending;

        while (!stop_requested_.load()) {
            const UniqueFile file(CreateFileW(config_.path.c_str(), GENERIC_READ,
                                               FILE_SHARE_READ | FILE_SHARE_WRITE |
                                                   FILE_SHARE_DELETE,
                                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                               nullptr));
            if (!file) {
                const auto error = GetLastError();
                if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
                    set_status("waiting_for_journal");
                } else {
                    set_status("open_failed", error);
                }
                std::this_thread::sleep_for(20ms);
                continue;
            }

            LARGE_INTEGER size{};
            if (!GetFileSizeEx(file.get(), &size)) {
                set_status("size_failed", GetLastError());
                std::this_thread::sleep_for(20ms);
                continue;
            }
            const auto file_size = static_cast<std::uint64_t>(size.QuadPart);
            if (file_size < offset) {
                offset = 0;
                pending.clear();
            }
            if (file_size == offset) {
                set_status("watching");
                std::this_thread::sleep_for(20ms);
                continue;
            }

            LARGE_INTEGER position{};
            position.QuadPart = static_cast<LONGLONG>(offset);
            if (!SetFilePointerEx(file.get(), position, nullptr, FILE_BEGIN)) {
                set_status("seek_failed", GetLastError());
                std::this_thread::sleep_for(20ms);
                continue;
            }

            std::array<char, 64 * 1024> buffer{};
            DWORD bytes_read = 0;
            if (!ReadFile(file.get(), buffer.data(), static_cast<DWORD>(buffer.size()),
                          &bytes_read, nullptr)) {
                set_status("read_failed", GetLastError());
                std::this_thread::sleep_for(20ms);
                continue;
            }
            offset += bytes_read;
            pending.append(buffer.data(), bytes_read);

            std::size_t newline = 0;
            while ((newline = pending.find('\n')) != std::string::npos) {
                auto record = pending.substr(0, newline);
                pending.erase(0, newline + 1);
                if (!record.empty() && record.back() == '\r') {
                    record.pop_back();
                }
                if (!record.empty()) {
                    process_record(record);
                }
            }
            set_status("watching");
        }
    }

    BindingJournalWatcherConfig config_;
    EventCallback callback_;
    std::atomic<bool> stop_requested_{};
    std::thread worker_;
    mutable std::mutex mutex_;
    BindingJournalHealth health_;
};

BindingJournalWatcher::BindingJournalWatcher(BindingJournalWatcherConfig config)
    : impl_(std::make_unique<Impl>(std::move(config))) {}

BindingJournalWatcher::~BindingJournalWatcher() = default;

void BindingJournalWatcher::start(EventCallback callback) { impl_->start(std::move(callback)); }

void BindingJournalWatcher::stop() { impl_->stop(); }

BindingJournalHealth BindingJournalWatcher::health() const { return impl_->health(); }

}  // namespace agent_edr
