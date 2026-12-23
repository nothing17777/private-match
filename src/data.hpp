// CSV loading and synthetic data. No real personal data is used anywhere.
#pragma once
#include <random>

#include "protocol.hpp"

namespace pm {

std::string normalize_email(std::string s);  // trim and lower-case
std::vector<std::string> load_ids(const std::string& path);
std::vector<Purchase> load_purchases(const std::string& path);

// Synthetic addresses of the form first.last[NN]@reserved-domain.
std::uint64_t pattern_space();
std::string pattern_email(std::uint64_t index);
std::string random_email(std::mt19937_64& rng);  // not in any name dictionary

struct Dataset {
    std::vector<std::string> platform;
    std::vector<Purchase> store;
};
// Exactly `overlap` customers appear on both sides.
Dataset make_dataset(std::size_t n_platform, std::size_t n_store, std::size_t overlap, std::uint64_t seed);

}  // namespace pm
