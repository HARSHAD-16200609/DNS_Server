#include "hfiles/parser.hpp"
#include "hfiles/codec.hpp"

#include <stdexcept>



DNSHeader parseDNSHeader(
    const uint8_t *buffer,
    size_t length)
{
    if (length < 12)
        throw std::runtime_error("Invalid DNS packet");

    DNSHeader header;

    header.id = read16(buffer, 0);
    header.flags = read16(buffer, 2);
    header.qdCount = read16(buffer, 4);
    header.anCount = read16(buffer, 6);
    header.nsCount = read16(buffer, 8);
    header.arCount = read16(buffer, 10);

    return header;
}

std::string decodeName(
    const uint8_t *buffer,
    size_t packetLength,
    size_t &offset)
{
    std::string domain;

    size_t position = offset;
    bool jumped = false;

    size_t jumps = 0;
    size_t expandedLength = 1;

    const size_t MAX_JUMPS = 16;

    while (true)
    {
        if (position >= packetLength)
            throw std::runtime_error("Unexpected end of DNS packet");

        uint8_t length = read8(buffer, position);

        if ((length & 0xC0) == 0xC0)
        {
            if (packetLength - position < 2)
                throw std::runtime_error("Incomplete compression pointer");

            uint16_t pointer = read16(buffer, position);

            size_t pointerOffset = pointer & 0x3FFF;

            if (pointerOffset >= position)
                throw std::runtime_error("Invalid compression pointer");

            if (!jumped)
            {
                offset = position + 2;
                jumped = true;
            }

            position = pointerOffset;

            if (++jumps > MAX_JUMPS)
                throw std::runtime_error("Too many compression jumps");

            continue;
        }

        if ((length & 0xC0) != 0)
            throw std::runtime_error("Invalid DNS label encoding");

        position++;

        if (length == 0)
        {
            if (!jumped)
                offset = position;

            break;
        }

        if (length > 63 || length > packetLength - position)
            throw std::runtime_error("Invalid DNS label length");

        expandedLength += length + 1;

        if (expandedLength > 255)
            throw std::runtime_error("DNS name exceeds maximum length");

        for (uint8_t i = 0; i < length; i++)
        {
            domain += static_cast<char>(buffer[position]);
            position++;
        }

        domain += '.';
    }

    if (!domain.empty())
        domain.pop_back();

    return domain;
}

DNSQuestion parseDNSQuestion(
    const uint8_t *buffer,
    size_t packetLength,
    size_t &offset)
{
    DNSQuestion question{};

    question.qname = decodeName(
        buffer,
        packetLength,
        offset);

    if (offset > packetLength || packetLength - offset < 4)
        throw std::runtime_error("Incomplete DNS question");

    question.qtype = read16(buffer, offset);
    offset += 2;

    question.qclass = read16(buffer, offset);
    offset += 2;

    return question;
}

