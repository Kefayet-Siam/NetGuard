
#include <iostream>
#include <string_view>

int main(int argc, char* argv[]) {
    constexpr std::string_view version = "0.1.0";

    if (argc == 2 && std::string_view(argv[1]) == "--version") {
        std::cout << "NetGuard v" << version << '\n';
        return 0;
    }

    std::cout << "NetGuard - Network Intrusion Detection\n"
              << "Usage: netguard [--version]\n";

    return 0;
}
