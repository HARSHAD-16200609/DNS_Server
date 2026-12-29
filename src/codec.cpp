#include "hfiles/codec.hpp"

void write8(std::vector<uint8_t> &buffer, uint8_t value)
{
    buffer.push_back(value);
}

void write16(std::vector<uint8_t> &buffer, uint16_t value)
{
    buffer.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
    buffer.push_back(static_cast<uint8_t>(value & 0xFF));
};

void write32(std::vector<uint8_t> &buffer, uint32_t value)
{
    buffer.push_back(static_cast<uint8_t>((value >> 24) & 0xFF));
    buffer.push_back(static_cast<uint8_t>((value >> 16) & 0xFF));
    buffer.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
    buffer.push_back(static_cast<uint8_t>(value & 0xFF));
};

uint8_t read8(const uint8_t *buffer, size_t offset)
{
    return buffer[offset];
}

uint16_t read16(const uint8_t *buffer, size_t offset)
{
    return (static_cast<uint16_t>(buffer[offset]) << 8) |
           static_cast<uint16_t>(buffer[offset + 1]);
}