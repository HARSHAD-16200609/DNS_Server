#include "hfiles/database.hpp"

#include <unordered_map>
#include <algorithm>
#include <cctype>

namespace {

const std::unordered_map<uint16_t, std::string> dnsQTypeMap = {
    {1, "A"},
    {2, "NS"},
    {5, "CNAME"},
    {6, "SOA"},
    {12, "PTR"},
    {15, "MX"},
    {16, "TXT"},
    {28, "AAAA"},
    {33, "SRV"},
    {255, "ANY"}
};

const std::unordered_map<uint16_t, std::string> dnsClassMap = {
    {1, "IN"},
    {3, "CH"},
    {4, "HS"},
    {255, "ANY"}
};

const std::unordered_map<std::string, std::vector<DNSRecord>> dnsDatabase = {

    {
        "dns.google",
        {
            {"dns.google", 1, 1, 300, {8, 8, 8, 8}},
            {"dns.google", 1, 1, 300, {8, 8, 4, 4}}
        }
    },

    {
        "one.one.one.one",
        {
            {"one.one.one.one", 1, 1, 300, {1, 1, 1, 1}}
        }
    },

    {
        "harshad.local",
        {
            {"harshad.local", 1, 1, 300, {192, 168, 1, 10}}
        }
    }
};

std::string normalizeDomain(const std::string& domain) {

    std::string result = domain;

    std::transform(
        result.begin(),
        result.end(),
        result.begin(),
        [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        }
    );

    return result;
}

}

const std::vector<DNSRecord>* getDNSRecords(
    const std::string& domain
) {
    std::string normalized = normalizeDomain(domain);

    auto it = dnsDatabase.find(normalized);

    if (it == dnsDatabase.end())
        return nullptr;

    return &it->second;
}

std::vector<const DNSRecord*> findMatchingRecords(
    const DNSQuestion& question
) {
    std::vector<const DNSRecord*> matchingRecords;

    const auto* records = getDNSRecords(question.qname);

    if (records == nullptr)
        return matchingRecords;

    for (const auto& record : *records) {

        if (record.type == question.qtype &&
            record.recordClass == question.qclass) {

            matchingRecords.push_back(&record);
        }
    }

    return matchingRecords;
}

std::string getTypeName(uint16_t type) {

    auto it = dnsQTypeMap.find(type);

    if (it == dnsQTypeMap.end())
        return "UNKNOWN";

    return it->second;
}

std::string getClassName(uint16_t recordClass) {

    auto it = dnsClassMap.find(recordClass);

    if (it == dnsClassMap.end())
        return "UNKNOWN";

    return it->second;
}