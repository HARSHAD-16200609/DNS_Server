#pragma once

#include <cstdint>
#include <array>
#include <string>

struct DNSHeader {
    uint16_t id;
    uint16_t flags;
    uint16_t qdCount;
    uint16_t anCount;
    uint16_t nsCount;
    uint16_t arCount;
};

struct DNSQuestion {
    std::string qname;
    uint16_t qtype;
    uint16_t qclass;
};

struct DNSRecord {
    std::string name;
    uint16_t type;
    uint16_t recordClass;
    uint32_t ttl;
    std::array<uint8_t, 4> data;
};