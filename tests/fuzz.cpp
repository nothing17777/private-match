// Mutation fuzzer for the message parsers and the framing layer.
// usage: fuzz [seconds] [seed]. Any crash, sanitizer report or unexpected
// exception type is a failure.
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <thread>

#include "protocol.hpp"

using namespace pm;

namespace {

std::mt19937_64 rng;

Bytes mutate(Bytes b, const Point& valid) {
    for (std::uint64_t edits = 1 + rng() % 4; edits > 0; --edits) {
        const auto at = b.empty() ? 0 : static_cast<std::ptrdiff_t>(rng() % b.size());
        switch (rng() % 7) {
            case 0:
                if (!b.empty()) b[static_cast<std::size_t>(at)] ^= static_cast<std::uint8_t>(1 << rng() % 8);
                break;
            case 1: b.resize(static_cast<std::size_t>(at)); break;
            case 2:
                for (auto n = 1 + rng() % 100; n > 0; --n) b.push_back(static_cast<std::uint8_t>(rng()));
                break;
            case 3:  // hostile count or length field
                if (b.size() >= 4) {
                    const std::uint32_t values[] = {0, 1, 2, 3, 1000000, 1000001, 0x7fffffff, 0xffffffff};
                    const std::uint32_t v = values[rng() % 8];
                    const std::size_t off = rng() % 2 ? 0 : rng() % (b.size() - 3);
                    for (std::size_t i = 0; i < 4; ++i) b[off + i] = static_cast<std::uint8_t>(v >> (24 - 8 * i));
                }
                break;
            case 4:  // splice in a valid element (duplicates, wrong places)
                b.insert(b.begin() + at, valid.begin(), valid.end());
                break;
            case 5:  // run of one byte: identity or non-canonical encodings
                std::fill_n(b.begin() + at, std::min<std::size_t>(32, b.size() - static_cast<std::size_t>(at)),
                            static_cast<std::uint8_t>(rng() % 2 ? 0 : 0xff));
                break;
            default:
                if (!b.empty()) b[static_cast<std::size_t>(at)] = static_cast<std::uint8_t>(rng());
        }
    }
    return b;
}

std::uint64_t accepted = 0, rejected = 0;

// A parser must either throw ProtocolError or accept input it can re-encode exactly.
template <class Parse, class Encode>
void check(const Bytes& in, Parse parse, Encode encode) {
    try {
        const auto value = parse(in);
        if (encode(value) != in) {
            std::fprintf(stderr, "accepted input does not round-trip\n");
            std::abort();
        }
        ++accepted;
    } catch (const ProtocolError&) {
        ++rejected;
    }
}

void parse_all(const Bytes& in) {
    check(in, parse_hello, encode_hello);
    check(in, parse_key, encode_key);
    check(in, parse_points, encode_points);
    check(in, parse_result, encode_result);
    for (Mode m : {Mode::Count, Mode::Sum}) {
        check(in, [m](View v) { return parse_store_set(v, m); },
              [m](const auto& items) { return encode_store_set(items, m); });
        check(in, [m](View v) { return parse_aggregate(v, m); }, encode_aggregate);
    }
}

Bytes frame(Msg type, const Bytes& payload) {
    Bytes f;
    for (int shift = 24; shift >= 0; shift -= 8) f.push_back(static_cast<std::uint8_t>(payload.size() >> shift));
    f.push_back(static_cast<std::uint8_t>(type));
    f.insert(f.end(), payload.begin(), payload.end());
    return f;
}

// Feeds a damaged byte stream to a live protocol party.
void attack_party(bool store_side, const Bytes& stream) {
    int fds[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) std::abort();
    std::thread writer([&] {
        if (::write(fds[1], stream.data(), stream.size()) < 0) std::perror("write");
        ::shutdown(fds[1], SHUT_WR);
    });
    {
        Connection c(fds[0], 1000);
        try {
            if (store_side)
                run_store(c, {{"a@example.com", 5}}, Params{});
            else
                run_platform(c, {"a@example.com"}, Params{});
            ++accepted;
        } catch (const ProtocolError&) {
            ++rejected;
        }
    }
    writer.join();
    ::close(fds[1]);
}

}  // namespace

int main(int argc, char** argv) {
    init_crypto();
    const int seconds = argc > 1 ? std::atoi(argv[1]) : 60;
    const std::uint64_t seed = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : std::random_device{}();
    rng.seed(seed);
    std::printf("fuzzing for %d s, seed %llu\n", seconds, static_cast<unsigned long long>(seed));
    std::fflush(stdout);

    const Point p = hash_to_point(Session{}, "p"), q = hash_to_point(Session{}, "q");
    const Hello platform{Role::Platform, Mode::Sum, 0, 50'000, {}};
    Hello store = platform;
    store.role = Role::Store;
    const std::vector<StoreItem> items = {{p, {q, p}}, {q, {p, q}}};
    const std::vector<Bytes> corpus = {
        encode_hello(platform),          encode_key(p),
        encode_points({p, q}),           encode_store_set(items, Mode::Sum),
        encode_store_set(items, Mode::Count), encode_aggregate({2, Ciphertext{p, q}}),
        encode_result(1234)};
    // Frames each party would receive, in order.
    const std::vector<std::pair<Msg, Bytes>> to_store = {
        {Msg::Hello, encode_hello(platform)}, {Msg::Masked, encode_points({p, q})},
        {Msg::Aggregate, encode_aggregate({0, Ciphertext{p, q}})}};
    const std::vector<std::pair<Msg, Bytes>> to_platform = {
        {Msg::Hello, encode_hello(store)},      {Msg::PublicKey, encode_key(p)},
        {Msg::Doubled, encode_points({q})},     {Msg::StoreSet, encode_store_set(items, Mode::Sum)},
        {Msg::Result, encode_result(10)}};

    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    std::uint64_t runs = 0;
    for (; std::chrono::steady_clock::now() < end; ++runs) {
        parse_all(mutate(corpus[rng() % corpus.size()], q));
        if (runs % 16 != 0) continue;
        const bool store_side = rng() % 2;
        const auto& script = store_side ? to_store : to_platform;
        const std::size_t target = rng() % script.size();
        const bool whole_frame = rng() % 2;  // damage the header too, or only the payload
        Bytes stream;
        for (std::size_t i = 0; i < script.size(); ++i) {
            const auto& [type, payload] = script[i];
            Bytes f = i != target ? frame(type, payload)
                      : whole_frame ? mutate(frame(type, payload), q) : frame(type, mutate(payload, q));
            stream.insert(stream.end(), f.begin(), f.end());
        }
        attack_party(store_side, stream);
    }
    std::printf("%llu mutated inputs; parser and party calls: %llu accepted, %llu rejected; no crashes\n", static_cast<unsigned long long>(runs),
                static_cast<unsigned long long>(accepted), static_cast<unsigned long long>(rejected));
}
