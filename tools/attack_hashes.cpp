// Dictionary attack on the naive approach: hashed emails can be guessed back.
// All addresses are synthetic.
#include <sodium.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <set>

#include "data.hpp"

using namespace pm;

int main() {
    init_crypto();
    const auto hash = [](const std::string& s) {
        Point h;
        crypto_hash_sha256(h.data(), reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
        return h;
    };

    // The victim list: 80% name-style addresses, 20% random strings.
    constexpr std::size_t kNamed = 8000, kRandom = 2000;
    std::mt19937_64 rng(2024);
    std::set<std::uint64_t> picked;
    while (picked.size() < kNamed) picked.insert(rng() % pattern_space());
    std::set<Point> leaked;
    for (auto i : picked) leaked.insert(hash(pattern_email(i)));
    while (leaked.size() < kNamed + kRandom) leaked.insert(hash(random_email(rng)));

    std::printf("targets: %zu hashed emails (%zu name-style, %zu random)\n", leaked.size(), kNamed, kRandom);
    std::printf("dictionary: %llu candidate addresses\n", static_cast<unsigned long long>(pattern_space()));
    for (unsigned threads : {1u, 4u}) {
        std::atomic<std::size_t> found{0};
        const auto start = std::chrono::steady_clock::now();
        parallel_for(pattern_space(), threads, [&](std::size_t i) {
            if (leaked.count(hash(pattern_email(i)))) ++found;
        });
        const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        std::printf("threads=%u  recovered %zu of %zu (%.1f%%) in %.2f s, %.2f million guesses/s\n", threads,
                    found.load(), leaked.size(), 100.0 * static_cast<double>(found) / static_cast<double>(leaked.size()), s,
                    static_cast<double>(pattern_space()) / s / 1e6);
    }
}
