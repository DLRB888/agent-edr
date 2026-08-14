#include "agent_edr/core/uid.hpp"

#include <iomanip>
#include <sstream>

namespace agent_edr {
namespace {

std::uint64_t fnv1a_64(std::string_view value) {
    std::uint64_t hash = 14695981039346656037ULL;
    for (const auto character : value) {
        hash ^= static_cast<unsigned char>(character);
        hash *= 1099511628211ULL;
    }
    return hash;
}

}  // namespace

std::string stable_uid(std::string_view type, std::string_view material) {
    std::ostringstream stream;
    stream << type << '-' << std::hex << std::setw(16) << std::setfill('0') << fnv1a_64(material);
    return stream.str();
}

std::string process_instance_key(std::string_view device_uid, std::string_view boot_uid,
                                 const ProcessRef& process) {
    std::ostringstream material;
    material << device_uid << '|' << boot_uid << '|';
    if (!process.process_key.empty()) {
        material << "key:" << process.process_key;
    } else {
        material << "pid:" << process.pid << "|start:" << process.start_time_ms;
    }
    return material.str();
}

std::string process_uid(std::string_view device_uid, std::string_view boot_uid,
                        const ProcessRef& process) {
    return stable_uid("process", process_instance_key(device_uid, boot_uid, process));
}

}  // namespace agent_edr
