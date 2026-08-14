#define NOMINMAX
#include <Windows.h>

#include <filesystem>
#include <fstream>

namespace {

bool write_marker(const std::filesystem::path& marker, const char* value) {
    std::ofstream output(marker, std::ios::binary | std::ios::trunc);
    output << value << '\n';
    return output.good();
}

}  // namespace

int wmain(int argument_count, wchar_t* arguments[]) {
    if (argument_count != 3) {
        return 2;
    }
    const std::filesystem::path ready_marker(arguments[1]);
    const std::filesystem::path completed_marker(arguments[2]);
    if (!write_marker(ready_marker, "ready")) {
        return 3;
    }

    // The primary thread deliberately enters an alertable wait. The simulator
    // queues a benign APC that calls Sleep(1), after which SleepEx returns.
    if (SleepEx(10'000, TRUE) != WAIT_IO_COMPLETION) {
        return 4;
    }
    return write_marker(completed_marker, "apc-observed") ? 0 : 5;
}
