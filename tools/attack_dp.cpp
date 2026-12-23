// Differencing attack. The store wants to know whether one person is on the
// platform's list. It runs the protocol with and without that person in its own
// list and compares the answers. Runs the real protocol every time.
#include <array>
#include <atomic>
#include <cmath>
#include <cstdio>

#include "data.hpp"

using namespace pm;

namespace {

constexpr unsigned kThreads = 4;
constexpr std::uint32_t kCap = 10'000;

struct World {
    std::vector<std::string> platform;  // 20 ordinary customers
    std::vector<Purchase> store;        // 10 of whom also shopped at the store
    std::string target = "target.person@example.com";
};

World make_world() {
    World w;
    const Dataset d = make_dataset(20, 20, 10, 5);
    w.platform = d.platform;
    w.store = d.store;
    return w;
}

struct Answer {
    double count, sum;
};

Answer query(const World& w, bool member, bool include_target, Mode mode, std::uint32_t eps) {
    auto platform = w.platform;
    if (member) platform.push_back(w.target);
    auto store = w.store;
    if (include_target) store.push_back({w.target, kCap});
    Params params;
    params.mode = mode;
    params.epsilon_milli = eps;
    params.cap = kCap;
    const auto out = run_pair(platform, store, params).second;
    return {static_cast<double>(out.released_count), static_cast<double>(out.released_sum.value_or(0))};
}

// Fraction of trials in which the attacker guesses membership correctly.
// score > 0 means "the target is on the list".
template <class F>
double accuracy(int trials, F score) {
    std::atomic<int> right{0};
    parallel_for(static_cast<std::size_t>(trials), kThreads, [&](std::size_t i) {
        const bool member = i % 2 == 0;  // half the trials each way
        if ((score(member) > 0) == member) ++right;
    });
    return 100.0 * right / trials;
}

}  // namespace

int main() {
    init_crypto();
    const World w = make_world();
    const Answer base = query(w, false, false, Mode::Sum, 0);
    const int trials = 2000;

    std::printf("Attacker accuracy in %% (50 = coin flip). %d trials per cell, %d for 20 repeats.\n", trials, 400);
    std::printf("\ncount only (all of epsilon goes to the count)\n");
    std::printf("%8s %14s %12s %14s %14s\n", "epsilon", "knows baseline", "DP limit", "two queries", "20 repeats");
    for (std::uint32_t eps : {0u, 500u, 1000u, 2000u}) {
        // Strongest attacker: already knows the true count without the target.
        const double strong = accuracy(trials, [&](bool m) {
            return query(w, m, true, Mode::Count, eps).count - base.count - 0.5;
        });
        const auto difference = [&](bool m) {
            return query(w, m, true, Mode::Count, eps).count - query(w, m, false, Mode::Count, eps).count;
        };
        const double two = accuracy(trials, [&](bool m) { return difference(m) - 0.5; });
        const double many = accuracy(400, [&](bool m) {
            double total = 0;
            for (int k = 0; k < 20; ++k) total += difference(m);
            return total / 20 - 0.5;
        });
        const double limit = eps ? 100.0 / (1 + std::exp(-static_cast<double>(eps) / 1000.0)) : 100.0;
        std::printf("%8.1f %14.1f %12.1f %14.1f %14.1f\n", eps / 1000.0, strong, limit, two, many);
        std::fflush(stdout);
    }

    std::printf("\ncount and sum (epsilon split in half), attacker reads both, two queries, 200 trials\n");
    std::printf("%8s %12s\n", "epsilon", "accuracy");
    for (std::uint32_t eps : {0u, 500u, 1000u, 2000u}) {
        const double both = accuracy(200, [&](bool m) {
            const Answer with = query(w, m, true, Mode::Sum, eps), without = query(w, m, false, Mode::Sum, eps);
            return (with.count - without.count - 0.5) + ((with.sum - without.sum) / kCap - 0.5);
        });
        std::printf("%8.1f %12.1f\n", eps / 1000.0, both);
        std::fflush(stdout);
    }
}
