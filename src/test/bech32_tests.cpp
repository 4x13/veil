// Copyright (c) 2017 Pieter Wuille
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bech32.h>
#include <test/test_veil.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(bech32_tests, BasicTestingSetup)

static bool CaseInsensitiveEqual(const std::string &s1, const std::string &s2)
{
    if (s1.size() != s2.size()) return false;
    for (size_t i = 0; i < s1.size(); ++i) {
        char c1 = s1[i];
        if (c1 >= 'A' && c1 <= 'Z') c1 -= ('A' - 'a');
        char c2 = s2[i];
        if (c2 >= 'A' && c2 <= 'Z') c2 -= ('A' - 'a');
        if (c1 != c2) return false;
    }
    return true;
}

BOOST_AUTO_TEST_CASE(bip173_testvectors_valid)
{
    static const std::string CASES[] = {
        "A12UEL5L",
        "a12uel5l",
        "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
        "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
        "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
        "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
        "?1ezyfcl",
    };
    for (const std::string& str : CASES) {
        auto ret = bech32::Decode(str);
        BOOST_CHECK(!ret.first.empty());
        std::string recode = bech32::Encode(ret.first, ret.second);
        BOOST_CHECK(!recode.empty());
        BOOST_CHECK(CaseInsensitiveEqual(str, recode));
    }
}

BOOST_AUTO_TEST_CASE(bip173_testvectors_invalid)
{
    static const std::string CASES[] = {
        " 1nwldj5",
        "\x7f""1axkwrx",
        "\x80""1eym55h",
        // NOTE: BIP173's "overall max length exceeded" vector (the 90-character
        // "an84characters...1569pvx" string) is intentionally NOT listed here. Veil raised the
        // Bech32 length limit from 90 to 122 to carry its longer stealth-address encodings
        // (src/bech32.cpp), so that string is a valid length for Veil and decodes successfully.
        // Veil's own length limit is checked by the too_long_is_rejected case below.
        "pzry9x0s0muk",
        "1pzry9x0s0muk",
        "x1b4n0q5v",
        "li1dgmt3",
        "de1lg7wt\xff",
        "A1G7SGD8",
        "10a06t8",
        "1qzzfhee",
        "a12UEL5L",
        "A12uEL5L",
    };
    for (const std::string& str : CASES) {
        auto ret = bech32::Decode(str);
        BOOST_CHECK(ret.first.empty());
    }
}

// Veil raised the Bech32 length limit from BIP173's 90 to 122 (src/bech32.cpp) so it can encode
// its longer stealth addresses. Check that boundary explicitly: the 90-character BIP173
// "too long for Bitcoin" vector is a valid length for Veil and decodes, while a string past
// Veil's own 122-character limit is still rejected before any checksum work.
BOOST_AUTO_TEST_CASE(veil_length_limit)
{
    // BIP173's "overall max length exceeded" vector (91 chars): too long under BIP173's 90-char
    // cap, but within Veil's 122-char limit -> decodes (non-empty HRP).
    const std::string overBitcoinLimit = "an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx";
    BOOST_CHECK(overBitcoinLimit.size() > 90 && overBitcoinLimit.size() <= 122);
    BOOST_CHECK(!bech32::Decode(overBitcoinLimit).first.empty());

    // 123 chars: past Veil's 122-character limit -> rejected regardless of contents.
    std::string tooLong(61, 'a');
    tooLong += '1';
    tooLong += std::string(61, 'q'); // total 123, contains a separator
    BOOST_CHECK_EQUAL(tooLong.size(), 123u);
    BOOST_CHECK(bech32::Decode(tooLong).first.empty());
}

BOOST_AUTO_TEST_SUITE_END()
