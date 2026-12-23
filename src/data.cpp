#include "data.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <set>

namespace pm {
namespace {

const char* const kFirst[] = {
    "ada",  "alan",  "alice", "amir", "ana",   "ben",   "bo",    "carla", "chen",  "cleo",  "dana",  "dev",   "elif",
    "emma", "eric",  "eva",   "farah", "finn", "gabe",  "gita",  "hana",  "hugo",  "ian",   "ines",  "ivan",  "jack",
    "jade", "jin",   "joan",  "kai",  "kira",  "lars",  "lena",  "leo",   "lina",  "luca",  "maya",  "mei",   "mila",
    "nia",  "noah",  "nora",  "omar", "otto",  "paul",  "petra", "priya", "quinn", "rafa",  "rina",  "rosa",  "sam",
    "sara", "sofia", "tara",  "theo", "tomas", "uma",   "vera",  "wei",   "yara",  "yuki",  "zane",  "zoe"};
const char* const kLast[] = {
    "abara",  "adler",  "ali",     "baker",  "bauer",  "bose",   "brown",  "castro", "chan",    "chavez", "cohen",
    "cruz",   "das",    "diaz",    "dubois", "evans",  "farah",  "fischer", "garcia", "gill",   "gomez",  "gupta",
    "haas",   "hall",   "ito",     "jain",   "jones",  "kaya",   "khan",   "kim",    "kowal",   "kumar",  "lee",
    "li",     "lopez",  "mann",    "mehta",  "moreno", "mori",   "nair",   "nguyen", "novak",   "okafor", "ortiz",
    "park",   "patel",  "perez",   "popov",  "rao",    "reyes",  "rossi",  "roy",    "ruiz",    "sato",   "shah",
    "silva",  "singh",  "smith",   "tanaka", "torres", "tran",   "wang",   "weber",  "zhang"};
const char* const kDomains[] = {"example.com", "example.net", "example.org", "mail.example", "post.example"};
constexpr std::uint64_t kSuffixes = 101;  // none, or 00..99

std::vector<std::string> split_rows(const std::string& path) {
    std::ifstream in(path);
    if (!in) throw ProtocolError("cannot open " + path);
    std::vector<std::string> rows;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || (rows.empty() && line.rfind("email", 0) == 0)) continue;  // header
        rows.push_back(line);
        if (rows.size() > kMaxItems) throw ProtocolError("too many rows in " + path);
    }
    return rows;
}

std::string checked_email(const std::string& raw) {
    std::string e = normalize_email(raw);
    if (e.size() < 3 || e.size() > 254 || e.find('@') == std::string::npos)
        throw ProtocolError("not an email address in input: '" + e.substr(0, 40) + "'");
    return e;
}

}  // namespace

std::string normalize_email(std::string s) {
    const auto space = [](unsigned char c) { return std::isspace(c) != 0; };
    s.erase(s.begin(), std::find_if_not(s.begin(), s.end(), space));
    s.erase(std::find_if_not(s.rbegin(), s.rend(), space).base(), s.end());
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::vector<std::string> load_ids(const std::string& path) {
    std::vector<std::string> out;
    for (const auto& row : split_rows(path)) out.push_back(checked_email(row.substr(0, row.find(','))));
    return out;
}

std::vector<Purchase> load_purchases(const std::string& path) {
    std::vector<Purchase> out;
    for (const auto& row : split_rows(path)) {
        const auto comma = row.find(',');
        const std::string amount = comma == std::string::npos ? "" : row.substr(comma + 1);
        if (amount.empty() || amount.size() > 12 || amount.find_first_not_of("0123456789") != std::string::npos)
            throw ProtocolError("amount must be a whole number of cents: '" + row.substr(0, 60) + "'");
        out.push_back({checked_email(row.substr(0, comma)), std::stoull(amount)});
    }
    return out;
}

std::uint64_t pattern_space() { return std::size(kFirst) * std::size(kLast) * kSuffixes * std::size(kDomains); }

std::string pattern_email(std::uint64_t i) {
    const char* first = kFirst[i % std::size(kFirst)];
    i /= std::size(kFirst);
    const char* last = kLast[i % std::size(kLast)];
    i /= std::size(kLast);
    const std::uint64_t n = i % kSuffixes;
    i /= kSuffixes;
    std::string suffix = n == 0 ? "" : std::string{char('0' + (n - 1) / 10), char('0' + (n - 1) % 10)};
    return std::string(first) + "." + last + suffix + "@" + kDomains[i % std::size(kDomains)];
}

std::string random_email(std::mt19937_64& rng) {
    std::string local(12, 'a');
    for (auto& c : local) c = "abcdefghijklmnopqrstuvwxyz0123456789"[rng() % 36];
    return local + "@example.com";
}

Dataset make_dataset(std::size_t n_platform, std::size_t n_store, std::size_t overlap, std::uint64_t seed) {
    if (overlap > n_platform || overlap > n_store) throw ProtocolError("overlap is larger than a set");
    const std::size_t total = n_platform + n_store - overlap;
    if (total > pattern_space() / 2) throw ProtocolError("dataset is too large for the name lists");
    std::mt19937_64 rng(seed);  // reproducible test data, not used for any secret
    std::set<std::uint64_t> used;
    std::vector<std::string> people;
    while (people.size() < total) {
        const std::uint64_t i = rng() % pattern_space();
        if (used.insert(i).second) people.push_back(pattern_email(i));
    }
    // people[0, overlap) are shared, then platform-only, then store-only.
    Dataset d;
    d.platform.assign(people.begin(), people.begin() + static_cast<std::ptrdiff_t>(n_platform));
    for (std::size_t i = 0; i < n_store; ++i) {
        const std::size_t who = i < overlap ? i : n_platform + (i - overlap);
        d.store.push_back({people[who], 500 + rng() % 9500});  // $5.00 to $99.99
    }
    std::shuffle(d.platform.begin(), d.platform.end(), rng);
    std::shuffle(d.store.begin(), d.store.end(), rng);
    return d;
}

}  // namespace pm
