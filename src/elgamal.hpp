// "Exponential" ElGamal: encrypts an integer m as (rG, mG + r*pk), so adding
// ciphertexts adds the integers. Built only from libsodium group operations.
#pragma once
#include "group.hpp"

namespace pm {

struct Ciphertext {
    Point a, b;
};
struct KeyPair {
    Scalar sk;
    Point pk;
};

KeyPair keygen();
Point base_times(std::int64_t m);  // mG, for any sign of m
Ciphertext encrypt(const Point& pk, std::int64_t m);
Ciphertext add(const Ciphertext& x, const Ciphertext& y);
// Decryption yields mG; m is recovered by searching [lo, hi].
std::int64_t decrypt(const Scalar& sk, const Ciphertext& c, std::int64_t lo, std::int64_t hi);

}  // namespace pm
