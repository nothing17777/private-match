// Message formats. Every parser checks sizes and every group element, and
// throws ProtocolError on anything unexpected. No I/O here, so it can be fuzzed.
#pragma once
#include <optional>
#include <span>

#include "elgamal.hpp"

namespace pm {

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;

constexpr std::size_t kMaxItems = 1'000'000;
constexpr std::uint32_t kMaxCap = 1'000'000;            // cents per customer
constexpr std::uint32_t kMaxEpsilonMilli = 100'000;     // epsilon <= 100

enum class Msg : std::uint8_t { Hello = 1, PublicKey, Masked, Doubled, StoreSet, Aggregate, Result };
enum class Role : std::uint8_t { Platform = 1, Store = 2 };
enum class Mode : std::uint8_t { Count = 1, Sum = 2 };

struct Hello {
    Role role;
    Mode mode;
    std::uint32_t epsilon_milli;  // 0 = no noise
    std::uint32_t cap;
    Session seed;
};
struct StoreItem {
    Point id;
    Ciphertext value;  // unused in Count mode
};
struct Aggregate {
    std::int64_t count;
    std::optional<Ciphertext> sum;
};

std::size_t max_payload(Msg type);

Bytes encode_hello(const Hello& h);
Hello parse_hello(View in);
Bytes encode_key(const Point& pk);
Point parse_key(View in);
Bytes encode_points(const std::vector<Point>& points);
std::vector<Point> parse_points(View in);
Bytes encode_store_set(const std::vector<StoreItem>& items, Mode mode);
std::vector<StoreItem> parse_store_set(View in, Mode mode);
Bytes encode_aggregate(const Aggregate& a);
Aggregate parse_aggregate(View in, Mode mode);
Bytes encode_result(std::int64_t sum);
std::int64_t parse_result(View in);

}  // namespace pm
