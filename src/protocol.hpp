// The DDH-based private intersection-sum protocol of Ion et al. (IEEE EuroS&P
// 2020, eprint 2019/723, figure 2), with exponential ElGamal for the values.
#pragma once
#include <string>

#include "net.hpp"

namespace pm {

struct Params {
    Mode mode = Mode::Sum;
    std::uint32_t epsilon_milli = 0;  // total privacy budget * 1000; 0 = exact
    std::uint32_t cap = 50'000;       // cents; one customer's spend is clipped to this
    unsigned threads = 1;
};
struct Purchase {
    std::string id;
    std::uint64_t cents;
};
struct PlatformOutput {
    std::size_t matched;  // exact: the platform computes this itself
    std::int64_t released_count;
    std::optional<std::int64_t> released_sum;
    std::uint64_t bytes_sent = 0;
};
struct StoreOutput {
    std::int64_t released_count;
    std::optional<std::int64_t> released_sum;
    std::uint64_t bytes_sent = 0;
};
// Secrets of one run, captured only by the walkthrough exporter.
struct Audit {
    Scalar key;
    Session session;
};

PlatformOutput run_platform(Connection& conn, const std::vector<std::string>& ids, const Params& params,
                            Audit* audit = nullptr);
StoreOutput run_store(Connection& conn, const std::vector<Purchase>& purchases, const Params& params,
                      Audit* audit = nullptr);

// Both parties on two threads in one process, for tests and tools. `tcp` picks a
// loopback TCP connection; otherwise a socket pair, which uses no ports.
std::pair<PlatformOutput, StoreOutput> run_pair(const std::vector<std::string>& ids,
                                                const std::vector<Purchase>& purchases, const Params& params,
                                                bool tcp = false);

}  // namespace pm
