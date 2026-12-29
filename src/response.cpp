#include "hfiles/response.hpp"
#include "hfiles/codec.hpp"



void buildDNSHeader(
    std::vector<uint8_t> &response,
    const DNSHeader &request,
    uint16_t answerCount)

{
    uint16_t flags = 0;

    flags |= (1 << 15);
    flags |= (1 << 10);
    flags |= (request.flags & (1 << 8));

    write16(response, request.id);
    write16(response, flags);
    write16(response, request.qdCount);
    write16(response, answerCount);
    write16(response, 0);
    write16(response, 0);
}


void buildDNSAnswerRecord(std::vector<uint8_t>
                              &response,
                          const DNSRecord &record)
{

    write16(response, 0xC00C);
    write16(response, record.type);
    write16(response, record.recordClass);
    write32(response, record.ttl);
    write16(response, 4);
    for (int i = 0; i < 4; i++)
    {
        response.push_back(record.data[i]);
    }
}

std::vector<uint8_t> buildDNSResponse(
    const uint8_t *requestBuffer,
    size_t questionEnd,
    const DNSHeader &request,
    const std::vector<const DNSRecord *> &answers)
{
    uint16_t ansCount = static_cast<uint16_t>(answers.size());
    std::vector<uint8_t> response;
    buildDNSHeader(response, request, ansCount);
    response.insert(
        response.end(),
        requestBuffer + 12,
        requestBuffer + questionEnd);

    for (const DNSRecord *record : answers)
    {
        buildDNSAnswerRecord(response, *record);
    }
    return response;
}


