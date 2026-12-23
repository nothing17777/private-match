#include "protocol.hpp"

#include <sodium.h>

#include <algorithm>
#include <exception>
#include <map>
#include <set>
#include <thread>

#include "dp.hpp"

namespace pm {
namespace {

constexpr int kPairTimeoutMs = 600'000;

void check_params(const Params& p) {
    if (p.cap == 0 || p.cap > kMaxCap) throw ProtocolError("cap out of range");
    if (p.epsilon_milli > kMaxEpsilonMilli) throw ProtocolError("epsilon out of range");
}

Hello make_hello(Role role, const Params& p) {
    Hello h{role, p.mode, p.epsilon_milli, p.cap, {}};
    randombytes_buf(h.seed.data(), h.seed.size());
    return h;
}

void check_peer(const Hello& peer, Role expected, const Params& p) {
    if (peer.role != expected) throw ProtocolError("peer has the wrong role");
    if (peer.mode != p.mode || peer.epsilon_milli != p.epsilon_milli || peer.cap != p.cap)
        throw ProtocolError("peer uses different settings (mode, epsilon or cap)");
}

// Both seeds go in, so neither side alone chooses the session value.
Session session_id(const Hello& platform, const Hello& store) {
    Session s;
    crypto_generichash_state st;
    crypto_generichash_init(&st, nullptr, 0, s.size());
    crypto_generichash_update(&st, platform.seed.data(), platform.seed.size());
    crypto_generichash_update(&st, store.seed.data(), store.seed.size());
    crypto_generichash_final(&st, s.data(), s.size());
    return s;
}

// With both a count and a sum released, each gets half the budget.
std::uint64_t noise_denominator(const Params& p) { return p.mode == Mode::Sum ? 2000 : 1000; }

}  // namespace

PlatformOutput run_platform(Connection& conn, const std::vector<std::string>& ids, const Params& params,
                            Audit* audit) {
    check_params(params);
    const std::set<std::string> unique(ids.begin(), ids.end());
    const std::vector<std::string> mine(unique.begin(), unique.end());
    if (mine.size() > kMaxItems) throw ProtocolError("input set is too large");

    // Setup
    const Hello hello = make_hello(Role::Platform, params);
    conn.send(Msg::Hello, encode_hello(hello));
    const Hello peer = parse_hello(conn.receive(Msg::Hello));
    check_peer(peer, Role::Store, params);
    Point pk{};
    if (params.mode == Mode::Sum) pk = parse_key(conn.receive(Msg::PublicKey));
    const Session session = session_id(hello, peer);
    const Scalar k = random_scalar();
    if (audit) *audit = {k, session};

    // Round 1: send H(v)^k1, shuffled.
    std::vector<Point> masked(mine.size());
    parallel_for(mine.size(), params.threads,
                 [&](std::size_t i) { masked[i] = mul(k, hash_to_point(session, mine[i])); });
    shuffle(masked);
    conn.send(Msg::Masked, encode_points(masked));

    // Round 2: our set comes back as H(v)^(k1 k2), in an order we cannot undo.
    const std::vector<Point> doubled = parse_points(conn.receive(Msg::Doubled));
    if (doubled.size() != mine.size()) throw ProtocolError("peer returned the wrong number of elements");
    std::vector<StoreItem> theirs = parse_store_set(conn.receive(Msg::StoreSet), params.mode);

    // Round 3: finish masking their set and compare.
    parallel_for(theirs.size(), params.threads, [&](std::size_t i) { theirs[i].id = mul(k, theirs[i].id); });
    const std::set<Point> lookup(doubled.begin(), doubled.end());
    std::vector<std::size_t> matches;
    for (std::size_t i = 0; i < theirs.size(); ++i)
        if (lookup.count(theirs[i].id)) matches.push_back(i);

    PlatformOutput out{matches.size(), static_cast<std::int64_t>(matches.size()), std::nullopt};
    const std::uint64_t eps = params.epsilon_milli, den = noise_denominator(params);
    if (eps) out.released_count += discrete_laplace(eps, den);
    Aggregate agg{out.released_count, std::nullopt};
    if (params.mode == Mode::Sum) {
        // Starting from a fresh encryption re-randomises the result. Without it the
        // store could work out which of its own ciphertexts were added together.
        const std::int64_t noise = eps ? discrete_laplace(eps, den * params.cap) : 0;
        Ciphertext total = encrypt(pk, noise);
        for (std::size_t i : matches) total = add(total, theirs[i].value);
        agg.sum = total;
    }
    conn.send(Msg::Aggregate, encode_aggregate(agg));
    if (params.mode == Mode::Sum) out.released_sum = parse_result(conn.receive(Msg::Result));
    out.bytes_sent = conn.bytes_sent();
    return out;
}

StoreOutput run_store(Connection& conn, const std::vector<Purchase>& purchases, const Params& params, Audit* audit) {
    check_params(params);
    // One entry per customer, clipped: this bounds what one person adds to the sum.
    std::map<std::string, std::uint64_t> totals;
    for (const auto& p : purchases) {
        auto& t = totals[p.id];
        t += std::min<std::uint64_t>(p.cents, params.cap);
        t = std::min<std::uint64_t>(t, params.cap);
    }
    const std::vector<std::pair<std::string, std::uint64_t>> mine(totals.begin(), totals.end());
    if (mine.size() > kMaxItems) throw ProtocolError("input set is too large");

    const Hello peer = parse_hello(conn.receive(Msg::Hello));
    check_peer(peer, Role::Platform, params);
    const Hello hello = make_hello(Role::Store, params);
    conn.send(Msg::Hello, encode_hello(hello));
    KeyPair keys{};
    if (params.mode == Mode::Sum) {
        keys = keygen();
        conn.send(Msg::PublicKey, encode_key(keys.pk));
    }
    const Session session = session_id(peer, hello);
    const Scalar k = random_scalar();
    if (audit) *audit = {k, session};

    std::vector<Point> doubled = parse_points(conn.receive(Msg::Masked));
    parallel_for(doubled.size(), params.threads, [&](std::size_t i) { doubled[i] = mul(k, doubled[i]); });
    shuffle(doubled);  // so the platform cannot tell which of its IDs is which

    std::vector<StoreItem> items(mine.size());
    parallel_for(mine.size(), params.threads, [&](std::size_t i) {
        items[i].id = mul(k, hash_to_point(session, mine[i].first));
        if (params.mode == Mode::Sum) items[i].value = encrypt(keys.pk, static_cast<std::int64_t>(mine[i].second));
    });
    shuffle(items);  // so a match does not point back to one of our rows
    conn.send(Msg::Doubled, encode_points(doubled));
    conn.send(Msg::StoreSet, encode_store_set(items, params.mode));

    const Aggregate agg = parse_aggregate(conn.receive(Msg::Aggregate), params.mode);
    StoreOutput out{agg.count, std::nullopt};
    if (params.mode == Mode::Sum) {
        // Noise has scale 2*cap/epsilon; 40 scales is exceeded with chance about e^-40.
        const std::int64_t margin =
            params.epsilon_milli ? static_cast<std::int64_t>(40ULL * 2000 * params.cap / params.epsilon_milli) : 0;
        const auto most = static_cast<std::int64_t>(mine.size() * std::uint64_t{params.cap});
        out.released_sum = decrypt(keys.sk, *agg.sum, -margin, most + margin);
        conn.send(Msg::Result, encode_result(*out.released_sum));
    }
    out.bytes_sent = conn.bytes_sent();
    return out;
}

std::pair<PlatformOutput, StoreOutput> run_pair(const std::vector<std::string>& ids,
                                                const std::vector<Purchase>& purchases, const Params& params,
                                                bool tcp) {
    auto [first, second] = tcp ? tcp_pair(kPairTimeoutMs) : socket_pair(kPairTimeoutMs);
    PlatformOutput platform{};
    StoreOutput store{};
    std::exception_ptr store_error;
    std::thread other([&, conn = std::move(second)]() mutable {
        try {
            Connection c = std::move(conn);  // closed when this block ends
            store = run_store(c, purchases, params);
        } catch (...) {
            store_error = std::current_exception();
        }
    });
    try {
        Connection c = std::move(first);
        platform = run_platform(c, ids, params);
    } catch (...) {  // the socket is closed by now, so the other thread will finish
        other.join();
        throw;
    }
    other.join();
    if (store_error) std::rethrow_exception(store_error);
    return {platform, store};
}

}  // namespace pm
