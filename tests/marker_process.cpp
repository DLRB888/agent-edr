#include <filesystem>
#include <fstream>
#include <string>

int wmain(int argument_count, wchar_t* arguments[]) {
    if (argument_count != 2 && argument_count != 3) {
        return 2;
    }

    const std::filesystem::path marker(arguments[1]);
    std::ofstream output(marker, std::ios::binary | std::ios::trunc);
    if (!output) {
        return 3;
    }
    output << "executed\n";
    if (!output.good()) {
        return 4;
    }
    return argument_count == 3 ? std::stoi(arguments[2]) : 0;
}
