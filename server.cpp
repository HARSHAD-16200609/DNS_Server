#include <iostream>
#include <array>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <cstdint>
#include <cstddef>
#include <unordered_map>
#include <string>
#include <vector>
#include <stdexcept>
#include <algorithm>
#include <cctype>

const std::unordered_map<uint16_t, std::string> dns_qtype_map = {
    {1, "A"},
    {2, "NS"},
    {5, "CNAME"},
    {6, "SOA"},
    {12, "PTR"},
    {15, "MX"},
    {16, "TXT"},
    {28, "AAAA"},
    {33, "SRV"},
    {255, "ANY"}};

const std::unordered_map<uint16_t, std::string> dnsClassMap = {
    {1, "IN"},
    {3, "CH"},
    {4, "HS"},
    {255, "ANY"}};

struct DNSHeader
{
    uint16_t id;
    uint16_t flags;
    uint16_t qdCount;
    uint16_t anCount;
    uint16_t nsCount;
    uint16_t arCount;
};

struct DNSQuestion
{
    std::string qname;
    uint16_t qtype;
    uint16_t qclass;
};

struct DNSRecord
{
    std::string name;
    uint16_t type;
    uint16_t recordClass;
    uint32_t ttl;
    std::array<uint8_t, 4> data;
};

const std::unordered_map<std::string, std::vector<DNSRecord>> dnsDatabase = {

    {"dns.google", {{"dns.google", 1, 1, 300, {8, 8, 8, 8}}, {"dns.google", 1, 1, 300, {8, 8, 4, 4}}}},

    {"one.one.one.one", {{"one.one.one.one", 1, 1, 300, {1, 1, 1, 1}}}},

    {"harshad.local", {{"harshad.local", 1, 1, 300, {192, 168, 1, 10}}}}};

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

std::string normalizeDomain(const std::string &domain)
{
    std::string result = domain;

    std::transform(
        result.begin(),
        result.end(),
        result.begin(),
        [](unsigned char c)
        {
            return static_cast<char>(std::tolower(c));
        });

    return result;
}

std::string getTypeName(uint16_t type)
{
    auto it = dns_qtype_map.find(type);

    if (it == dns_qtype_map.end())
        return "UNKNOWN";

    return it->second;
}

std::string getClassName(uint16_t recordClass)
{
    auto it = dnsClassMap.find(recordClass);

    if (it == dnsClassMap.end())
        return "UNKNOWN";

    return it->second;
}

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

const std::vector<DNSRecord> *getDNSRecords(
    const std::string &domain)
{
    std::string normalized = normalizeDomain(domain);

    auto it = dnsDatabase.find(normalized);

    if (it == dnsDatabase.end())
        return nullptr;

    return &it->second;
}

std::vector<const DNSRecord *> findMatchingRecords(
    const DNSQuestion &question)
{
    std::vector<const DNSRecord *> matchingRecords;

    const auto *records = getDNSRecords(question.qname);

    if (records == nullptr)
        return matchingRecords;

    for (const auto &record : *records)
    {
        if (record.type == question.qtype &&
            record.recordClass == question.qclass)
        {
            matchingRecords.push_back(&record);
        }
    }

    return matchingRecords;
}

void printDNSRecords(
    const std::vector<const DNSRecord *> &records)
{
    if (records.empty())
    {
        std::cout << "No matching DNS records found.\n";
        return;
    }

    for (const auto *rec : records)
    {
        std::cout
            << "Name: " << rec->name
            << " | Type: " << getTypeName(rec->type)
            << " | Class: " << getClassName(rec->recordClass)
            << " | TTL: " << rec->ttl
            << " | IP: "
            << static_cast<int>(rec->data[0]) << "."
            << static_cast<int>(rec->data[1]) << "."
            << static_cast<int>(rec->data[2]) << "."
            << static_cast<int>(rec->data[3])
            << '\n';
    }
}

int main()
{
    int server_fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (server_fd == -1)
    {
        perror("socket");
        return 1;
    }

    sockaddr_in server_addr{};

    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(5300);

    if (bind(
            server_fd,
            reinterpret_cast<sockaddr *>(&server_addr),
            sizeof(server_addr)) == -1)
    {
        perror("bind");
        close(server_fd);
        return 1;
    }

    std::cout << "DNS server listening on UDP port 5300...\n";

    while (true)
    {
        sockaddr_in client_addr{};

        socklen_t client_addr_len = sizeof(client_addr);

        uint8_t buffer[4096]{};

        ssize_t bytes_received = recvfrom(
            server_fd,
            buffer,
            sizeof(buffer),
            0,
            reinterpret_cast<sockaddr *>(&client_addr),
            &client_addr_len);

        if (bytes_received == -1)
        {
            perror("recvfrom");
            continue;
        }

        try
        {
            size_t packetLength = static_cast<size_t>(bytes_received);

            char client_ip[INET_ADDRSTRLEN]{};

            inet_ntop(
                AF_INET,
                &client_addr.sin_addr,
                client_ip,
                sizeof(client_ip));

            std::cout << "\nReceived " << bytes_received
                      << " bytes from " << client_ip
                      << ":" << ntohs(client_addr.sin_port)
                      << '\n';

            DNSHeader header = parseDNSHeader(
                buffer,
                packetLength);

            std::cout << "\nDNS Header\n";

            std::cout << "ID: " << header.id << '\n';
            std::cout << "Flags: " << header.flags << '\n';
            std::cout << "Questions: " << header.qdCount << '\n';
            std::cout << "Answers: " << header.anCount << '\n';
            std::cout << "Authority: " << header.nsCount << '\n';
            std::cout << "Additional: " << header.arCount << '\n';

            if (header.flags & 0x8000)
            {
                std::cout << "Received a DNS response, ignoring.\n";
                continue;
            }

            if (header.qdCount != 1)
            {
                std::cout << "Unsupported question count.\n";
                continue;
            }

            size_t offset = 12;

            DNSQuestion question = parseDNSQuestion(
                buffer,
                packetLength,
                offset);

            std::cout << "\nDNS Question\n";

            std::cout << "Domain: " << question.qname << '\n';
            std::cout << "Type: " << getTypeName(question.qtype)
                      << " (" << question.qtype << ")\n";

            std::cout << "Class: " << getClassName(question.qclass)
                      << " (" << question.qclass << ")\n";

            std::cout << "Question ends at offset: "
                      << offset << '\n';

            auto matchingRecords = findMatchingRecords(question);

            std::cout << "\nDatabase Results\n";

            printDNSRecords(matchingRecords);



      std::vector<uint8_t> response = buildDNSResponse(buffer,offset,header,matchingRecords);
            sendto(
                server_fd,
                response.data(),
                response.size(),
                0,
                (sockaddr *)&client_addr,
                client_addr_len);
        }
        catch (const std::exception &e)
        {
            std::cerr << "DNS parsing error: "
                      << e.what() << '\n';
        }
    }

    close(server_fd);

    return 0;
}