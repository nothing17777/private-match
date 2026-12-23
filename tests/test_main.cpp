// Unit and end-to-end tests. Built with AddressSanitizer and UBSan.
#include <sodium.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cmath>
#include <cstdio>
#include <map>
#include <set>
#include <thread>

#include "data.hpp"
#include "dp.hpp"

using namespace pm;

namespace {

int failures = 0, checks = 0;

#define CHECK(cond)                                                      \
    do {                                                                 \
        ++checks;                                                        \
        if (!(cond)) {                                                   \
            ++failures;                                                  \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
        }                                                                \
    } while (0)

// True if fn throws a ProtocolError whose message contains `text`.
template <class F>
bool rejects(F fn, const std::string& text = "") {
    try {
        fn();
    } catch (const ProtocolError& e) {
        if (std::string(e.what()).find(text) != std::string::npos) return true;
        std::printf("unexpected message: %s\n", e.what());
    }
    return false;
}

Point some_point(const std::string& s) { return hash_to_point(Session{}, s); }

void test_group() {
    const Point p = some_point("a@example.com");
    CHECK(p == some_point("a@example.com"));
    CHECK(p != some_point("b@example.com"));
    CHECK(p != hash_to_point(Session{1}, "a@example.com"));  // sessions do not link
    const Scalar x = random_scalar(), y = random_scalar();
    CHECK(mul(x, mul(y, p)) == mul(y, mul(x, p)));  // the property the protocol relies on
    CHECK(valid_point(p));
    Point bad;
    bad.fill(0xff);
    CHECK(!valid_point(bad));
    CHECK(!valid_point(Point{}));
    CHECK(rejects([&] { mul(x, bad); }));
    std::vector<int> v(100);
    for (int i = 0; i < 100; ++i) v[static_cast<std::size_t>(i)] = i;
    auto shuffled = v;
    shuffle(shuffled);
    CHECK(shuffled != v);  // fails with probability 1/100!
    CHECK(std::set<int>(shuffled.begin(), shuffled.end()).size() == 100);
    CHECK(rejects([] { parallel_for(10, 4, [](std::size_t i) { if (i == 7) throw ProtocolError("boom"); }); }, "boom"));
}

void test_elgamal() {
    const KeyPair k = keygen();
    for (std::int64_t m : {0LL, 1LL, 2LL, 999LL, 1'000'000LL, -5LL, -100'000LL})
        CHECK(decrypt(k.sk, encrypt(k.pk, m), -100'000, 1'000'000) == m);
    const Ciphertext sum = add(encrypt(k.pk, 1234), encrypt(k.pk, 4321));
    CHECK(decrypt(k.sk, sum, 0, 10'000) == 5555);
    CHECK(encrypt(k.pk, 7).b != encrypt(k.pk, 7).b);  // randomised
    CHECK(add(sum, encrypt(k.pk, 0)).a != sum.a);     // refreshing changes the bytes
    CHECK(rejects([&] { decrypt(k.sk, encrypt(k.pk, 50), 0, 49); }, "outside"));
    CHECK(rejects([&] { decrypt(k.sk, sum, 0, std::int64_t{1} << 41); }, "too large"));
}

void test_noise() {
    // Compare samples with the exact distribution; bounds are many standard errors wide.
    for (const auto& [s, t] : {std::pair<std::uint64_t, std::uint64_t>{1, 1}, {500, 1000}, {3, 2}}) {
        const double q = std::exp(-static_cast<double>(s) / static_cast<double>(t));
        const double var = 2 * q / ((1 - q) * (1 - q)), p0 = (1 - q) / (1 + q);
        const int n = 100'000;
        double total = 0, squares = 0;
        int zeros = 0;
        for (int i = 0; i < n; ++i) {
            const auto y = static_cast<double>(discrete_laplace(s, t));
            total += y;
            squares += y * y;
            zeros += y == 0;
        }
        CHECK(std::fabs(total / n) < 8 * std::sqrt(var / n));
        CHECK(std::fabs(squares / n / var - 1) < 0.08);
        CHECK(std::fabs(static_cast<double>(zeros) / n - p0) < 0.012);
    }
    CHECK(rejects([] { discrete_laplace(0, 1); }));
}

void test_data() {
    CHECK(normalize_email("  Ada.Ali@Example.COM \t") == "ada.ali@example.com");
    CHECK(normalize_email("   ").empty());
    const Dataset d = make_dataset(50, 40, 25, 3);
    std::set<std::string> a(d.platform.begin(), d.platform.end());
    std::size_t both = 0;
    for (const auto& r : d.store) both += a.count(r.id);
    CHECK(a.size() == 50 && d.store.size() == 40 && both == 25);
    CHECK(rejects([] { make_dataset(1, 1, 2, 1); }));

    const std::string path = "build/test_input.csv";
    const auto write = [&](const char* text) {
        std::FILE* f = std::fopen(path.c_str(), "w");
        std::fputs(text, f);
        std::fclose(f);
    };
    write("email,amount_cents\r\nA@x.example,100\r\nb@x.example,5\r\n\n");
    const auto rows = load_purchases(path);
    CHECK(rows.size() == 2 && rows[0].id == "a@x.example" && rows[0].cents == 100);
    CHECK(load_ids(path).size() == 2);
    for (const char* bad : {"a@x.example,-1\n", "a@x.example,1.5\n", "a@x.example\n", "nobody,5\n",
                            "a@x.example,99999999999999999999\n"}) {
        write(bad);
        CHECK(rejects([&] { load_purchases(path); }));
    }
    CHECK(rejects([] { load_ids("build/no-such-file.csv"); }, "cannot open"));
}

void test_wire() {
    const Point p = some_point("p"), q = some_point("q");
    const Hello h{Role::Store, Mode::Sum, 1000, 500, Session{9}};
    CHECK(parse_hello(encode_hello(h)).seed == h.seed);
    CHECK(parse_points(encode_points({p, q})) == std::vector<Point>({p, q}));
    CHECK(parse_points(encode_points({})).empty());
    CHECK(parse_result(encode_result(-12345)) == -12345);
    const auto items = parse_store_set(encode_store_set({{p, {q, p}}}, Mode::Sum), Mode::Sum);
    CHECK(items.size() == 1 && items[0].id == p && items[0].value.a == q);
    CHECK(parse_aggregate(encode_aggregate({-3, std::nullopt}), Mode::Count).count == -3);

    Bytes b = encode_points({p, q});
    Bytes shorter(b.begin(), b.end() - 1), longer = b;
    longer.push_back(0);
    CHECK(rejects([&] { parse_points(shorter); }, "length"));
    CHECK(rejects([&] { parse_points(longer); }, "length"));
    CHECK(rejects([] { parse_points(Bytes{0xff, 0xff, 0xff, 0xff}); }, "too many"));
    CHECK(rejects([] { parse_points(Bytes{0, 0}); }, "truncated"));
    CHECK(rejects([&] { parse_points(encode_points({p, p})); }, "duplicate"));
    CHECK(rejects([&] { parse_points(encode_points({Point{}})); }, "invalid group element"));
    Point junk;
    junk.fill(0xfe);
    CHECK(rejects([&] { parse_key(encode_key(junk)); }, "invalid group element"));
    CHECK(rejects([&] { parse_store_set(encode_store_set({{p, {junk, q}}}, Mode::Sum), Mode::Sum); }));
    Bytes hello = encode_hello(h);
    hello[0] = 'X';
    CHECK(rejects([&] { parse_hello(hello); }, "version"));
    Hello big = h;
    big.cap = kMaxCap + 1;
    CHECK(rejects([&] { parse_hello(encode_hello(big)); }, "cap"));
}

// Runs a real platform against a peer that just writes `bytes`, then hangs up.
void against_raw_peer(const Bytes& bytes, const std::string& expected, bool hang_up = true) {
    int fds[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    CHECK(::write(fds[1], bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()));
    if (hang_up) ::shutdown(fds[1], SHUT_WR);
    Connection c(fds[0], 200);
    CHECK(rejects([&] { run_platform(c, {"a@example.com"}, Params{}); }, expected));
    ::close(fds[1]);
}

void test_network() {
    against_raw_peer({}, "closed");
    against_raw_peer({}, "timed out", false);
    against_raw_peer({0, 0}, "timed out", false);                       // stalls mid-header
    against_raw_peer({0xff, 0xff, 0xff, 0xff, 1}, "too large");         // 4 GB claim
    against_raw_peer({0, 0, 0, 1, 7, 0}, "unexpected message type");
    against_raw_peer({0, 0, 0, 46, 1, 'P'}, "closed");                  // cut off mid-payload
    Params other;
    other.cap = 1;
    CHECK(rejects([&] {
        auto [a, b] = tcp_pair(2000);
        std::thread t([conn = std::move(b)]() mutable {
            Connection c = std::move(conn);
            c.send(Msg::Hello, encode_hello({Role::Store, Mode::Sum, 0, 77, {}}));
        });
        t.join();
        run_platform(a, {}, other);
    }, "different settings"));
}

void check_against_plain(const std::vector<std::string>& ids, const std::vector<Purchase>& rows, Mode mode,
                         unsigned threads, std::uint32_t cap, bool tcp = false) {
    const std::set<std::string> a(ids.begin(), ids.end());
    std::map<std::string, std::uint64_t> spend;
    for (const auto& r : rows) spend[r.id] += r.cents;
    std::int64_t count = 0, sum = 0;
    for (const auto& [id, cents] : spend)
        if (a.count(id)) {
            ++count;
            sum += static_cast<std::int64_t>(std::min<std::uint64_t>(cents, cap));
        }
    Params params;
    params.mode = mode;
    params.threads = threads;
    params.cap = cap;
    const auto [platform, store] = run_pair(ids, rows, params, tcp);
    CHECK(platform.released_count == count && store.released_count == count);
    CHECK(static_cast<std::int64_t>(platform.matched) == count);
    if (mode == Mode::Sum)
        CHECK(platform.released_sum == sum && store.released_sum == sum);
    else
        CHECK(!platform.released_sum && !store.released_sum);
}

void test_protocol() {
    std::mt19937_64 rng(123);
    for (int trial = 0; trial < 1000; ++trial) {
        const std::size_t universe = 1 + rng() % 40;
        std::vector<std::string> ids(rng() % 25);
        std::vector<Purchase> rows(rng() % 25);
        for (auto& id : ids) id = std::to_string(rng() % universe) + "@example.com";
        for (auto& r : rows) r = {std::to_string(rng() % universe) + "@example.com", rng() % 3000};
        check_against_plain(ids, rows, trial % 2 ? Mode::Sum : Mode::Count, static_cast<unsigned>(1 + trial % 3), 4000, trial < 20);
    }
    const Dataset d = make_dataset(2000, 1500, 700, 9);
    check_against_plain(d.platform, d.store, Mode::Sum, 4, 50'000, true);
    check_against_plain({}, {}, Mode::Sum, 1, 100);

    // With noise, both sides still agree and the noise is not always zero.
    Params noisy;
    noisy.epsilon_milli = 500;
    noisy.cap = 1000;
    std::set<std::int64_t> counts, sums;
    for (int i = 0; i < 20; ++i) {
        const auto [p, s] = run_pair({"a@example.com"}, {{"a@example.com", 500}}, noisy);
        CHECK(p.matched == 1 && p.released_count == s.released_count && p.released_sum == s.released_sum);
        counts.insert(s.released_count);
        sums.insert(*s.released_sum);
    }
    CHECK(counts.size() > 1 && sums.size() > 1);
}

}  // namespace

int main() {
    init_crypto();
    test_group();
    test_elgamal();
    test_noise();
    test_data();
    test_wire();
    test_network();
    test_protocol();
    std::printf("%d checks, %d failures\n", checks, failures);
    return failures != 0;
}
