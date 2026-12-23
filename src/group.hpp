// Thin helpers over libsodium's ristretto255 group. All cryptography is libsodium's.
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace pm {

using Point = std::array<std::uint8_t, 32>;    // encoded group element
using Scalar = std::array<std::uint8_t, 32>;   // secret exponent
using Session = std::array<std::uint8_t, 32>;  // fresh per protocol run

struct ProtocolError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

void init_crypto();
Point hash_to_point(const Session& session, const std::string& id);
Scalar random_scalar();
Point mul(const Scalar& k, const Point& p);
Point add(const Point& p, const Point& q);
Point sub(const Point& p, const Point& q);
bool valid_point(const Point& p);  // canonical encoding and not the identity
std::uint64_t uniform_below(std::uint64_t n);

// Fisher-Yates with a cryptographic RNG: the order is what hides who matched.
template <class T>
void shuffle(std::vector<T>& v) {
    for (std::size_t i = v.size(); i > 1; --i) std::swap(v[i - 1], v[uniform_below(i)]);
}

void parallel_for(std::size_t n, unsigned threads, const std::function<void(std::size_t)>& fn);

}  // namespace pm
