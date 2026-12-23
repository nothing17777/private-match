#include <cmath>
#include <fstream>
#include <iostream>
#include <map>

#include "data.hpp"

namespace {

const char* const kUsage =
    "usage:\n"
    "  pmatch gen      --dir DIR [--platform N] [--store N] [--overlap N] [--seed N]\n"
    "  pmatch platform --input ids.csv       (listens on 127.0.0.1; start this first)\n"
    "  pmatch store    --input purchases.csv (connects to it)\n"
    "options for platform and store (both must use the same mode, epsilon and cap):\n"
    "  --port 7788  --mode sum|count  --epsilon 0  --cap 50000  --threads 1  --timeout 120\n";

using Options = std::map<std::string, std::string>;

Options parse(int argc, char** argv) {
    static const char* const known[] = {"dir",  "platform", "store", "overlap", "seed",    "input",
                                        "port", "mode",     "epsilon", "cap",   "threads", "timeout"};
    Options o;
    for (int i = 2; i < argc; i += 2) {
        const std::string key = argv[i];
        bool ok = false;
        for (const char* k : known) ok = ok || key == std::string("--") + k;
        if (!ok || i + 1 >= argc) throw pm::ProtocolError("bad option: " + key + "\n" + kUsage);
        o[key.substr(2)] = argv[i + 1];
    }
    return o;
}

std::uint64_t number(const Options& o, const std::string& key, std::uint64_t fallback, std::uint64_t max) {
    const auto it = o.find(key);
    if (it == o.end()) return fallback;
    const std::string& s = it->second;
    if (s.empty() || s.size() > 18 || s.find_first_not_of("0123456789") != std::string::npos || std::stoull(s) > max)
        throw pm::ProtocolError("--" + key + " must be a whole number up to " + std::to_string(max));
    return std::stoull(s);
}

std::uint32_t epsilon_milli(const Options& o) {
    const auto it = o.find("epsilon");
    if (it == o.end()) return 0;
    std::size_t used = 0;
    const double e = std::stod(it->second, &used);
    if (used != it->second.size() || !(e == 0 || (e >= 0.001 && e <= 100)))
        throw pm::ProtocolError("--epsilon must be 0 (off) or between 0.001 and 100");
    return static_cast<std::uint32_t>(std::llround(e * 1000));
}

void generate(const Options& o) {
    const auto n1 = number(o, "platform", 1000, pm::kMaxItems), n2 = number(o, "store", 800, pm::kMaxItems);
    const auto overlap = number(o, "overlap", 300, pm::kMaxItems);
    const auto d = pm::make_dataset(n1, n2, overlap, number(o, "seed", 1, 1'000'000'000));
    const std::string dir = o.count("dir") ? o.at("dir") : ".";
    std::ofstream p(dir + "/platform.csv"), s(dir + "/store.csv");
    if (!p || !s) throw pm::ProtocolError("cannot write into " + dir);
    p << "email\n";
    for (const auto& id : d.platform) p << id << "\n";
    s << "email,amount_cents\n";
    for (const auto& r : d.store) s << r.id << "," << r.cents << "\n";
    std::cout << "wrote " << n1 << " platform and " << n2 << " store customers, " << overlap << " shared\n";
}

void report(std::int64_t count, const std::optional<std::int64_t>& sum, bool noisy) {
    const char* tag = noisy ? " (with noise)" : "";
    std::cout << "shared customers" << tag << ": " << count << "\n";
    if (sum) std::cout << "their total spend in cents" << tag << ": " << *sum << "\n";
}

int run(int argc, char** argv) {
    if (argc < 2) throw pm::ProtocolError(kUsage);
    const std::string cmd = argv[1];
    const Options o = parse(argc, argv);
    if (cmd == "gen") {
        generate(o);
        return 0;
    }
    if ((cmd != "platform" && cmd != "store") || !o.count("input")) throw pm::ProtocolError(kUsage);

    pm::Params params;
    const std::string mode = o.count("mode") ? o.at("mode") : "sum";
    if (mode != "sum" && mode != "count") throw pm::ProtocolError("--mode must be sum or count");
    params.mode = mode == "sum" ? pm::Mode::Sum : pm::Mode::Count;
    params.epsilon_milli = epsilon_milli(o);
    params.cap = static_cast<std::uint32_t>(number(o, "cap", params.cap, pm::kMaxCap));
    params.threads = static_cast<unsigned>(number(o, "threads", 1, 256));
    const auto port = static_cast<std::uint16_t>(number(o, "port", 7788, 65535));
    const int timeout_ms = static_cast<int>(number(o, "timeout", 120, 86400) * 1000);
    const bool noisy = params.epsilon_milli != 0;

    if (cmd == "platform") {
        const auto ids = pm::load_ids(o.at("input"));
        pm::Listener listener(port);
        std::cout << "listening on 127.0.0.1:" << listener.port() << std::endl;
        pm::Connection conn = listener.accept(timeout_ms);
        const auto out = pm::run_platform(conn, ids, params);
        report(out.released_count, out.released_sum, noisy);
        if (noisy) std::cout << "exact matches seen by this side only: " << out.matched << "\n";
        std::cout << "bytes sent: " << conn.bytes_sent() << "\n";
    } else {
        const auto purchases = pm::load_purchases(o.at("input"));
        pm::Connection conn = pm::connect_local(port, timeout_ms);
        const auto out = pm::run_store(conn, purchases, params);
        report(out.released_count, out.released_sum, noisy);
        std::cout << "bytes sent: " << conn.bytes_sent() << "\n";
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        pm::init_crypto();
        return run(argc, argv);
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
