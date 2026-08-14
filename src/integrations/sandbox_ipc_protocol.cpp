#include "agent_edr/integrations/sandbox_ipc_protocol.hpp"

#include <charconv>
#include <cctype>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <utility>

namespace agent_edr {
namespace {

constexpr std::size_t kMaximumIpcLineBytes = 8 * 1024 * 1024;
constexpr std::size_t kMaximumJsonDepth = 64;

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
    throw std::invalid_argument("sandbox IPC contains an invalid Unicode escape");
}

void append_utf8(std::string& output, std::uint32_t code_point) {
    if (code_point <= 0x7f) {
        output.push_back(static_cast<char>(code_point));
    } else if (code_point <= 0x7ff) {
        output.push_back(static_cast<char>(0xc0 | (code_point >> 6)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
    } else if (code_point <= 0xffff) {
        output.push_back(static_cast<char>(0xe0 | (code_point >> 12)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
    } else {
        output.push_back(static_cast<char>(0xf0 | (code_point >> 18)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 12) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
    }
}

class JsonCursor {
   public:
    explicit JsonCursor(std::string_view input) : input_(input) {
        if (input.size() > kMaximumIpcLineBytes) {
            throw std::invalid_argument("sandbox IPC line exceeds the 8 MiB limit");
        }
    }

    void skip_whitespace() {
        while (position_ < input_.size() &&
               (input_[position_] == ' ' || input_[position_] == '\t' ||
                input_[position_] == '\r' || input_[position_] == '\n')) {
            ++position_;
        }
    }

    [[nodiscard]] bool consume(char expected) {
        skip_whitespace();
        if (position_ >= input_.size() || input_[position_] != expected) {
            return false;
        }
        ++position_;
        return true;
    }

    void expect(char expected, std::string_view message) {
        if (!consume(expected)) {
            throw std::invalid_argument(std::string(message));
        }
    }

    [[nodiscard]] char peek() {
        skip_whitespace();
        if (position_ >= input_.size()) {
            throw std::invalid_argument("sandbox IPC JSON ended unexpectedly");
        }
        return input_[position_];
    }

    [[nodiscard]] bool at_end() {
        skip_whitespace();
        return position_ == input_.size();
    }

    [[nodiscard]] std::size_t position_after_whitespace() {
        skip_whitespace();
        return position_;
    }

    [[nodiscard]] std::string parse_string() {
        skip_whitespace();
        if (position_ >= input_.size() || input_[position_++] != '"') {
            throw std::invalid_argument("sandbox IPC expected a JSON string");
        }

        std::string output;
        while (position_ < input_.size()) {
            const auto character = input_[position_++];
            if (character == '"') {
                return output;
            }
            if (static_cast<unsigned char>(character) < 0x20) {
                throw std::invalid_argument("sandbox IPC string contains a control character");
            }
            if (character != '\\') {
                output.push_back(character);
                continue;
            }
            if (position_ >= input_.size()) {
                break;
            }
            const auto escaped = input_[position_++];
            switch (escaped) {
                case '"':
                case '\\':
                case '/':
                    output.push_back(escaped);
                    break;
                case 'b':
                    output.push_back('\b');
                    break;
                case 'f':
                    output.push_back('\f');
                    break;
                case 'n':
                    output.push_back('\n');
                    break;
                case 'r':
                    output.push_back('\r');
                    break;
                case 't':
                    output.push_back('\t');
                    break;
                case 'u':
                    append_utf8(output, parse_unicode_escape());
                    break;
                default:
                    throw std::invalid_argument("sandbox IPC has an invalid string escape");
            }
        }
        throw std::invalid_argument("sandbox IPC has an unterminated string");
    }

    [[nodiscard]] bool parse_boolean() {
        skip_whitespace();
        if (input_.substr(position_, 4) == "true") {
            position_ += 4;
            return true;
        }
        if (input_.substr(position_, 5) == "false") {
            position_ += 5;
            return false;
        }
        throw std::invalid_argument("sandbox IPC expected a JSON boolean");
    }

    [[nodiscard]] std::uint64_t parse_unsigned() {
        skip_whitespace();
        const auto start = position_;
        if (position_ < input_.size() && input_[position_] == '0') {
            ++position_;
            if (position_ < input_.size() && input_[position_] >= '0' &&
                input_[position_] <= '9') {
                throw std::invalid_argument("sandbox IPC integer has a leading zero");
            }
        } else {
            while (position_ < input_.size() && input_[position_] >= '0' &&
                   input_[position_] <= '9') {
                ++position_;
            }
        }
        if (start == position_) {
            throw std::invalid_argument("sandbox IPC expected an unsigned integer");
        }
        std::uint64_t value = 0;
        const auto result =
            std::from_chars(input_.data() + start, input_.data() + position_, value);
        if (result.ec != std::errc{}) {
            throw std::invalid_argument("sandbox IPC integer is out of range");
        }
        return value;
    }

    void skip_value(std::size_t depth = 0) {
        if (depth >= kMaximumJsonDepth) {
            throw std::invalid_argument("sandbox IPC JSON nesting is too deep");
        }
        switch (peek()) {
            case '"':
                (void)parse_string();
                return;
            case '{':
                skip_object(depth + 1);
                return;
            case '[':
                skip_array(depth + 1);
                return;
            case 't':
            case 'f':
                (void)parse_boolean();
                return;
            case 'n':
                consume_literal("null");
                return;
            default:
                skip_number();
                return;
        }
    }

   private:
    [[nodiscard]] std::uint32_t parse_four_hex_digits() {
        if (position_ + 4 > input_.size()) {
            throw std::invalid_argument("sandbox IPC has a short Unicode escape");
        }
        std::uint32_t value = 0;
        for (int digit = 0; digit < 4; ++digit) {
            value = (value << 4) | hex_digit(input_[position_++]);
        }
        return value;
    }

    [[nodiscard]] std::uint32_t parse_unicode_escape() {
        const auto first = parse_four_hex_digits();
        if (first < 0xd800 || first > 0xdfff) {
            return first;
        }
        if (first > 0xdbff || position_ + 6 > input_.size() || input_[position_] != '\\' ||
            input_[position_ + 1] != 'u') {
            throw std::invalid_argument("sandbox IPC has an invalid Unicode surrogate");
        }
        position_ += 2;
        const auto second = parse_four_hex_digits();
        if (second < 0xdc00 || second > 0xdfff) {
            throw std::invalid_argument("sandbox IPC has an invalid Unicode surrogate pair");
        }
        return 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
    }

    void consume_literal(std::string_view literal) {
        skip_whitespace();
        if (input_.substr(position_, literal.size()) != literal) {
            throw std::invalid_argument("sandbox IPC contains an invalid JSON literal");
        }
        position_ += literal.size();
    }

    void skip_number() {
        skip_whitespace();
        const auto start = position_;
        if (position_ < input_.size() && input_[position_] == '-') {
            ++position_;
        }
        if (position_ < input_.size() && input_[position_] == '0') {
            ++position_;
            if (position_ < input_.size() && input_[position_] >= '0' &&
                input_[position_] <= '9') {
                throw std::invalid_argument("sandbox IPC number has a leading zero");
            }
        } else {
            const auto integer_start = position_;
            while (position_ < input_.size() && input_[position_] >= '0' &&
                   input_[position_] <= '9') {
                ++position_;
            }
            if (integer_start == position_) {
                throw std::invalid_argument("sandbox IPC number has no integer digits");
            }
        }
        if (position_ < input_.size() && input_[position_] == '.') {
            ++position_;
            const auto fraction_start = position_;
            while (position_ < input_.size() && input_[position_] >= '0' &&
                   input_[position_] <= '9') {
                ++position_;
            }
            if (fraction_start == position_) {
                throw std::invalid_argument("sandbox IPC number has no fractional digits");
            }
        }
        if (position_ < input_.size() &&
            (input_[position_] == 'e' || input_[position_] == 'E')) {
            ++position_;
            if (position_ < input_.size() &&
                (input_[position_] == '+' || input_[position_] == '-')) {
                ++position_;
            }
            const auto exponent_start = position_;
            while (position_ < input_.size() && input_[position_] >= '0' &&
                   input_[position_] <= '9') {
                ++position_;
            }
            if (exponent_start == position_) {
                throw std::invalid_argument("sandbox IPC number has no exponent digits");
            }
        }
        if (start == position_) {
            throw std::invalid_argument("sandbox IPC contains an invalid JSON value");
        }
    }

    void skip_object(std::size_t depth) {
        expect('{', "sandbox IPC expected an object");
        if (consume('}')) {
            return;
        }
        for (;;) {
            (void)parse_string();
            expect(':', "sandbox IPC object field is missing a colon");
            skip_value(depth);
            if (consume('}')) {
                return;
            }
            expect(',', "sandbox IPC object is missing a comma");
        }
    }

    void skip_array(std::size_t depth) {
        expect('[', "sandbox IPC expected an array");
        if (consume(']')) {
            return;
        }
        for (;;) {
            skip_value(depth);
            if (consume(']')) {
                return;
            }
            expect(',', "sandbox IPC array is missing a comma");
        }
    }

    std::string_view input_;
    std::size_t position_{};
};

void remember_field(std::unordered_set<std::string>& fields, const std::string& name) {
    if (!fields.insert(name).second) {
        throw std::invalid_argument("sandbox IPC contains a duplicate field: " + name);
    }
}

bool is_agent_environment_name(std::string_view name) {
    return name == workbuddy_session_variable() || name == workbuddy_tool_call_variable() ||
           name == workbuddy_conversation_request_variable();
}

void parse_environment(JsonCursor& cursor, EnvironmentMap& environment) {
    cursor.expect('{', "sandbox IPC env must be an object");
    if (cursor.consume('}')) {
        return;
    }
    std::unordered_set<std::string> fields;
    for (;;) {
        const auto name = cursor.parse_string();
        remember_field(fields, name);
        cursor.expect(':', "sandbox IPC env field is missing a colon");
        if (is_agent_environment_name(name)) {
            environment.emplace(name, cursor.parse_string());
        } else {
            cursor.skip_value();
        }
        if (cursor.consume('}')) {
            return;
        }
        cursor.expect(',', "sandbox IPC env is missing a comma");
    }
}

struct ParsedData {
    EnvironmentMap environment;
    std::uint32_t pid{};
    std::string process_id;
};

void parse_data(JsonCursor& cursor, ParsedData& data) {
    if (cursor.peek() != '{') {
        cursor.skip_value();
        return;
    }
    cursor.expect('{', "sandbox IPC data must be an object");
    if (cursor.consume('}')) {
        return;
    }
    std::unordered_set<std::string> fields;
    for (;;) {
        const auto name = cursor.parse_string();
        remember_field(fields, name);
        cursor.expect(':', "sandbox IPC data field is missing a colon");
        if (name == "env") {
            parse_environment(cursor, data.environment);
        } else if (name == "pid") {
            const auto pid = cursor.parse_unsigned();
            if (pid > std::numeric_limits<std::uint32_t>::max()) {
                throw std::invalid_argument("sandbox IPC PID is out of range");
            }
            data.pid = static_cast<std::uint32_t>(pid);
        } else if (name == "processId") {
            data.process_id = cursor.parse_string();
        } else {
            cursor.skip_value();
        }
        if (cursor.consume('}')) {
            return;
        }
        cursor.expect(',', "sandbox IPC data is missing a comma");
    }
}

}  // namespace

std::optional<SandboxIpcMessage> parse_sandbox_ipc_message(std::string_view line) {
    JsonCursor cursor(line);
    cursor.expect('{', "sandbox IPC message must be an object");

    std::string session_uid;
    std::string message_id;
    std::string command;
    ParsedData data;
    bool success = false;
    bool has_success = false;
    std::unordered_set<std::string> fields;

    if (!cursor.consume('}')) {
        for (;;) {
            const auto name = cursor.parse_string();
            remember_field(fields, name);
            cursor.expect(':', "sandbox IPC message field is missing a colon");
            if (name == "sessionId") {
                session_uid = cursor.parse_string();
            } else if (name == "messageId") {
                message_id = cursor.parse_string();
            } else if (name == "command") {
                command = cursor.parse_string();
            } else if (name == "success") {
                success = cursor.parse_boolean();
                has_success = true;
            } else if (name == "data") {
                parse_data(cursor, data);
            } else {
                cursor.skip_value();
            }
            if (cursor.consume('}')) {
                break;
            }
            cursor.expect(',', "sandbox IPC message is missing a comma");
        }
    }
    if (!cursor.at_end()) {
        throw std::invalid_argument("sandbox IPC has data after the JSON object");
    }
    if (command != "RunExecutable") {
        return std::nullopt;
    }
    if (session_uid.empty() || message_id.empty()) {
        throw std::invalid_argument("RunExecutable IPC message is missing Session or Message ID");
    }

    return SandboxIpcMessage{
        has_success ? SandboxIpcMessageKind::RunExecutableResponse
                    : SandboxIpcMessageKind::RunExecutableRequest,
        std::move(session_uid),
        std::move(message_id),
        std::move(data.environment),
        success,
        data.pid,
        std::move(data.process_id),
    };
}

SandboxCliConfigRewrite rewrite_sandbox_cli_ipc_address(std::string_view config_json,
                                                        std::string_view replacement) {
    if (replacement.empty()) {
        throw std::invalid_argument("sandbox relay IPC address cannot be empty");
    }
    for (const auto character : replacement) {
        const auto value = static_cast<unsigned char>(character);
        if (!std::isalnum(value) && character != '_' && character != '-') {
            throw std::invalid_argument("sandbox relay IPC address contains an unsafe character");
        }
    }

    JsonCursor cursor(config_json);
    cursor.expect('{', "sandbox CLI config must be an object");
    std::unordered_set<std::string> fields;
    std::string original;
    std::size_t value_start = 0;
    std::size_t value_end = 0;
    if (!cursor.consume('}')) {
        for (;;) {
            const auto name = cursor.parse_string();
            remember_field(fields, name);
            cursor.expect(':', "sandbox CLI config field is missing a colon");
            if (name == "ipcAddress") {
                value_start = cursor.position_after_whitespace();
                original = cursor.parse_string();
                value_end = cursor.position_after_whitespace();
            } else {
                cursor.skip_value();
            }
            if (cursor.consume('}')) {
                break;
            }
            cursor.expect(',', "sandbox CLI config is missing a comma");
        }
    }
    if (!cursor.at_end()) {
        throw std::invalid_argument("sandbox CLI config has trailing data");
    }
    if (original.empty()) {
        throw std::invalid_argument("sandbox CLI config is missing ipcAddress");
    }

    std::string rewritten;
    rewritten.reserve(config_json.size() + replacement.size());
    rewritten.append(config_json.substr(0, value_start));
    rewritten.push_back('"');
    rewritten.append(replacement);
    rewritten.push_back('"');
    rewritten.append(config_json.substr(value_end));
    return {std::move(original), std::move(rewritten)};
}

}  // namespace agent_edr
