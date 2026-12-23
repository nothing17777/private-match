#include "elgamal.hpp"

#include <sodium.h>

#include <cmath>
#include <map>

namespace pm {

Point base_times(std::int64_t m) {
    Point out{};  // all zero bytes is the identity, which is 0*G
    if (m == 0) return out;
    Scalar s{};
    std::uint64_t mag = m < 0 ? 0 - static_cast<std::uint64_t>(m) : static_cast<std::uint64_t>(m);
    for (std::size_t i = 0; i < 8; ++i) s[i] = static_cast<std::uint8_t>(mag >> (8 * i));
    if (crypto_scalarmult_ristretto255_base(out.data(), s.data()) != 0)
        throw ProtocolError("scalar multiplication failed");
    return m < 0 ? sub(Point{}, out) : out;
}

KeyPair keygen() {
    KeyPair k;
    k.sk = random_scalar();
    if (crypto_scalarmult_ristretto255_base(k.pk.data(), k.sk.data()) != 0)
        throw ProtocolError("key generation failed");
    return k;
}

Ciphertext encrypt(const Point& pk, std::int64_t m) {
    const Scalar r = random_scalar();  // fresh randomness hides equal values
    Ciphertext c;
    if (crypto_scalarmult_ristretto255_base(c.a.data(), r.data()) != 0)
        throw ProtocolError("encryption failed");
    c.b = add(base_times(m), mul(r, pk));
    return c;
}

Ciphertext add(const Ciphertext& x, const Ciphertext& y) {
    return {add(x.a, y.a), add(x.b, y.b)};
}

// Baby-step giant-step: about 2*sqrt(range) group operations.
std::int64_t decrypt(const Scalar& sk, const Ciphertext& c, std::int64_t lo, std::int64_t hi) {
    if (hi < lo || static_cast<std::uint64_t>(hi - lo) >= (std::uint64_t{1} << 40))
        throw ProtocolError("decryption range too large");
    const auto range = static_cast<std::uint64_t>(hi - lo) + 1;
    const auto step = static_cast<std::uint64_t>(std::ceil(std::sqrt(static_cast<double>(range))));

    std::map<Point, std::uint64_t> baby;  // jG -> j
    Point cur{};
    const Point g = base_times(1);
    for (std::uint64_t j = 0; j < step; ++j) {
        baby.emplace(cur, j);
        cur = add(cur, g);
    }

    Point target = sub(sub(c.b, mul(sk, c.a)), base_times(lo));  // (m - lo)G
    const Point giant = base_times(static_cast<std::int64_t>(step));
    for (std::uint64_t i = 0; i * step < range; ++i) {
        auto it = baby.find(target);
        if (it != baby.end() && i * step + it->second < range)
            return lo + static_cast<std::int64_t>(i * step + it->second);
        target = sub(target, giant);
    }
    throw ProtocolError("decrypted value is outside the expected range");
}

}  // namespace pm
