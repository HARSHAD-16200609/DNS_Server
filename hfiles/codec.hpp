#pragma once

#include <cstdint>
#include <cstddef>
#include <vector>


uint8_t read8(const uint8_t* buffer, size_t offset);

uint16_t read16(const uint8_t* buffer, size_t offset);


void write8(std::vector<uint8_t>& buffer, uint8_t value);

void write16(std::vector<uint8_t>& buffer, uint16_t value);

void write32(std::vector<uint8_t>& buffer, uint32_t value);