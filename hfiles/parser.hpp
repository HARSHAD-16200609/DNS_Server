#pragma once

#include "hfiles/types.hpp"
#include <cstddef>
#include <cstdint>

DNSHeader parseDNSHeader(
    const uint8_t* buffer,
    size_t length
);

std::string decodeName(
    const uint8_t* buffer,
    size_t packetLength,
    size_t& offset
);

DNSQuestion parseDNSQuestion(
    const uint8_t* buffer,
    size_t packetLength,
    size_t& offset
);