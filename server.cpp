#include <iostream>
#include <cstring>
#include <unistd.h>
#include <arpa/inet.h>
#include <cstdint>
#include <cstddef>

uint16_t read16(const uint8_t *buffer, size_t offset)
{
    return (static_cast<uint16_t>(buffer[offset]) << 8) |
           static_cast<uint16_t>(buffer[offset + 1]);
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

DNSHeader parseDNSHeader(const uint8_t *buffer,size_t length){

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
       DNSHeader parsedHeader =  parseDNSHeader(buffer, bytes_received);
       std::cout << "DNS Header: ID=" << parsedHeader.id << ", Flags=" << parsedHeader.flags << ", QDCount=" << parsedHeader.qdCount << ", ANCount=" << parsedHeader.anCount << ", NSCount=" << parsedHeader.nsCount << ", ARCount=" << parsedHeader.arCount << std::endl;
    }

    close(server_fd);

    return 0;
}