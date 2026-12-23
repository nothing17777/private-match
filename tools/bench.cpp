// Time and bytes for the private protocol and for the naive hashed exchange.
// usage: bench [size threads]   (no arguments: the standard table)
#include <sodium.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <thread>

#include "data.hpp"

using namespace pm;

namespace {

double seconds_since(std::chrono::steady_clock::time_point t) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t).count();
}

Point sha256(const std::string& s) {
    Point h;
    crypto_hash_sha256(h.data(), reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
    return h;
}

struct Sample {
    double seconds;
    std::uint64_t bytes;
};

// Naive: the platform sends hashed emails; the store matches and replies.
Sample naive(const Dataset& d) {
    const auto start = std::chrono::steady_clock::now();
    auto [a, b] = tcp_pair(600'000);
    std::thread store([&, conn = std::move(b)]() mutable {
        std::map<Point, std::uint64_t> mine;
        for (const auto& p : d.store) mine[sha256(p.id)] += p.cents;
        const Bytes in = conn.receive(Msg::Masked);
        std::uint64_t sum = 0;
        for (std::size_t at = 0; at + 32 <= in.size(); at += 32) {
            Point h;
            std::memcpy(h.data(), in.data() + at, h.size());
            if (const auto it = mine.find(h); it != mine.end()) sum += it->second;
        }
        conn.send(Msg::Result, encode_result(static_cast<std::int64_t>(sum)));
    });
    Bytes hashes;
    for (const auto& id : d.platform) {
        const Point h = sha256(id);
        hashes.insert(hashes.end(), h.begin(), h.end());
    }
    a.send(Msg::Masked, hashes);
    a.receive(Msg::Result);
    store.join();
    return {seconds_since(start), a.bytes_sent() + 13};  // 13 = the reply frame
}

Sample private_match(const Dataset& d, Mode mode, unsigned threads, std::size_t expected) {
    Params params;
    params.mode = mode;
    params.threads = threads;
    const auto start = std::chrono::steady_clock::now();
    const auto [platform, store] = run_pair(d.platform, d.store, params, true);
    const double took = seconds_since(start);
    if (platform.matched != expected) throw ProtocolError("benchmark result is wrong");
    return {took, platform.bytes_sent + store.bytes_sent};
}

template <class F>
void row(const char* name, std::size_t n, unsigned threads, int reps, F run) {
    std::vector<double> times;
    std::uint64_t bytes = 0;
    for (int i = 0; i < reps; ++i) {
        const Sample s = run();
        times.push_back(s.seconds);
        bytes = s.bytes;
    }
    std::sort(times.begin(), times.end());
    std::printf("%-8s %8zu %8u %5d %10.3f %12llu\n", name, n, threads, reps, times[times.size() / 2],
                static_cast<unsigned long long>(bytes));
    std::fflush(stdout);
}

}  // namespace

int main(int argc, char** argv) {
    init_crypto();
    std::vector<std::size_t> sizes = {1000, 10'000, 100'000};
    std::vector<unsigned> thread_counts = {1, 4};
    if (argc == 3) {
        sizes = {std::stoull(argv[1])};
        thread_counts = {static_cast<unsigned>(std::stoul(argv[2]))};
    }
    std::printf("both sets the same size, half of each shared; median wall time over TCP\n");
    std::printf("%-8s %8s %8s %5s %10s %12s\n", "method", "size", "threads", "reps", "seconds", "bytes");
    for (std::size_t n : sizes) {
        const Dataset d = make_dataset(n, n, n / 2, 42);
        const int reps = n <= 10'000 ? 3 : 1;
        row("naive", n, 1, 3, [&] { return naive(d); });
        for (unsigned t : thread_counts) {
            row("count", n, t, reps, [&] { return private_match(d, Mode::Count, t, n / 2); });
            row("sum", n, t, reps, [&] { return private_match(d, Mode::Sum, t, n / 2); });
        }
    }
}
