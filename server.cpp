#include <iostream>
#include <unistd.h>
#include <arpa/inet.h>
#include <cstdint>
#include <cstddef>
#include <unordered_map>
#include <cstdint>
#include <string>

std::unordered_map<uint16_t, std::string> dns_qtype_map = {
    {1, "A"}, {2, "NS"}, {5, "CNAME"}, {6, "SOA"}, {12, "PTR"}, {15, "MX"}, {16, "TXT"}, {28, "AAAA"}, {33, "SRV"}, {255, "ANY"}};

std::unordered_map<uint16_t, std::string> dnsClassMap = {
    {1, "IN"},
    {3, "CH"},
    {4, "HS"},
    {255, "ANY"}};

uint16_t read16(const uint8_t *buffer, size_t offset)
{
    return (static_cast<uint16_t>(buffer[offset]) << 8) |
           static_cast<uint16_t>(buffer[offset + 1]);
}

uint8_t read8(const uint8_t *buffer, size_t offset)
{
    return buffer[offset];
}

struct DNSHeader
{
    uint16_t id;
    uint16_t flags;
    uint16_t qdCount;
    uint16_t anCount;
    uint16_t nsCount;
    uint16_t arCount;
};

DNSHeader parseDNSHeader(const uint8_t *buffer, size_t length)
{

    if (length < 12)
    {
        throw std::runtime_error("Invalid DNS packet");
    }

    DNSHeader header;
    header.id = read16(buffer, 0);
    header.flags = read16(buffer, 2);
    header.qdCount = read16(buffer, 4);
    header.anCount = read16(buffer, 6);
    header.nsCount = read16(buffer, 8);
    header.arCount = read16(buffer, 10);

    return header;
}

struct DNSQuestion
{
    std::string qname;
    uint16_t qtype;
    uint16_t qclass;
};

std::string decodeName(
    const uint8_t *buffer,
    size_t packetLength,
    size_t &offset)
{
    std::string domain;

    size_t position = offset;
    bool jumped = false;

    size_t jumps = 0;
    const size_t MAX_JUMPS = 16;

    while (true)
    {
        if (position >= packetLength)
            throw std::runtime_error("Unexpected end of DNS packet");

        uint8_t length = read8(buffer, position);

        if ((length & 0xC0) == 0xC0)
        {
            if (position + 1 >= packetLength)
                throw std::runtime_error("Incomplete compression pointer");

            uint16_t pointer = read16(buffer, position);
            size_t pointerOffset = pointer & 0x3FFF;

            if (pointerOffset >= packetLength || pointerOffset >= position)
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

DNSQuestion parseDNSQuestion(const uint8_t *buffer, size_t packetLength, size_t offset)
{

    DNSQuestion question;

    if (decodeName(buffer, packetLength, offset) == "")
    {
        std::cerr << "DNS QUERY NAME CAN'T BE EMPTY";
        return question;
    }
    if (packetLength - offset < 2)
        throw std::runtime_error("Missing QTYPE");

    question.qtype = read16(buffer, offset);
    offset += 2;

    if (packetLength - offset < 2)
        throw std::runtime_error("Missing QCLASS");

    question.qclass = read16(buffer, offset);
    offset += 2;

    return question;
}

int main()
{
    int server_fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (server_fd == -1)
    {
        std::cerr << "Failed to create socket" << std::endl;
        return 1;
    }

    struct sockaddr_in server_fd_addr = {};

    server_fd_addr.sin_family = AF_INET;
    server_fd_addr.sin_addr.s_addr = INADDR_ANY;
    server_fd_addr.sin_port = htons(5300);

    if (bind(server_fd, (struct sockaddr *)&server_fd_addr,
             sizeof(server_fd_addr)) == -1)
    {
        std::cerr << "Failed to bind socket" << std::endl;
        close(server_fd);
        return 1;
    }

    std::cout << "DNS server listening on UDP port 5300..."
              << std::endl;

    while (true)
    {
        struct sockaddr_in client_addr = {};
        socklen_t client_addr_len = sizeof(client_addr);

        uint8_t buffer[4096] = {};

        ssize_t bytes_received = recvfrom(
            server_fd,
            buffer,
            sizeof(buffer),
            0,
            (struct sockaddr *)&client_addr,
            &client_addr_len);

        if (bytes_received == -1)
        {
            std::cerr << "Failed to receive datagram" << std::endl;
            continue;
        }

        char client_ip[INET_ADDRSTRLEN];

        inet_ntop(
            AF_INET,
            &client_addr.sin_addr,
            client_ip,
            sizeof(client_ip));

        std::cout << "Received " << bytes_received
                  << " bytes from " << client_ip
                  << ":" << ntohs(client_addr.sin_port)
                  << std::endl;
        DNSHeader parsedHeader = parseDNSHeader(buffer, bytes_received);
        std::cout << "DNS Header: ID=" << parsedHeader.id << ", Flags=" << parsedHeader.flags << ", QDCount=" << parsedHeader.qdCount << ", ANCount=" << parsedHeader.anCount << ", NSCount=" << parsedHeader.nsCount << ", ARCount=" << parsedHeader.arCount << std::endl;
        DNSQuestion ques = parseDNSQuestion(buffer, bytes_received, 12);

        std::cout << "qname : " << ques.qname << std::endl;
        std::cout << "qclass : " << dnsClassMap.at(ques.qclass) << std::endl;
        std::cout << "qtype : " << dns_qtype_map.at(ques.qtype) << std::endl;
    }

    close(server_fd);

    return 0;
}