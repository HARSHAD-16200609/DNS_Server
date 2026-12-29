#pragma once

#include "hfiles/types.hpp"

#include <vector>
#include <string>

const std::vector<DNSRecord>* getDNSRecords(
    const std::string& domain
);

std::vector<const DNSRecord*> findMatchingRecords(
    const DNSQuestion& question
);

std::string getTypeName(uint16_t type);

std::string getClassName(uint16_t recordClass);