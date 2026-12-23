// Writes group operations computed by libsodium, so the test can check the browser version against them.
#include <cstdio>
#include <string>

#include "elgamal.hpp"
#include "group.hpp"

using namespace pm;

int main() {
    init_crypto();
    const auto hex = [](const auto& bytes) {
        std::string s;
        char two[3];
        for (const std::uint8_t b : bytes) std::snprintf(two, sizeof two, "%02x", b), s += two;
        return s;
    };
    Session session{};
    for (std::size_t i = 0; i < session.size(); ++i) session[i] = static_cast<std::uint8_t>(i * 7 + 1);
    std::printf("{\"session\":\"%s\",\"rows\":[\n", hex(session).c_str());
    for (int i = 0; i < 40; ++i) {
        const std::string id = "person" + std::to_string(i) + "@example.com";
        const Scalar k = random_scalar();
        const Point h = hash_to_point(session, id);
        const Point m = mul(k, h);
        std::printf("%s{\"id\":\"%s\",\"hash\":\"%s\",\"k\":\"%s\",\"mul\":\"%s\",\"sum\":\"%s\",\"base\":\"%s\"}", i ? ",\n" : "",
                    id.c_str(), hex(h).c_str(), hex(k).c_str(), hex(m).c_str(), hex(add(h, m)).c_str(), hex(base_times(i * 997)).c_str());
    }
    std::printf("\n]}\n");
}
