#pragma once

#include "hfiles/types.hpp"

#include <vector>
#include <cstdint>
#include <cstddef>

void buildDNSHeader(
    std::vector<uint8_t>& response,
    const DNSHeader& request,
    uint16_t answerCount
);

void buildDNSAnswerRecord(
    std::vector<uint8_t>& response,
    const DNSRecord& record
);

std::vector<uint8_t> buildDNSResponse(
    const uint8_t* requestBuffer,
    size_t questionEnd,
    const DNSHeader& request,
    const std::vector<const DNSRecord*>& answers
);