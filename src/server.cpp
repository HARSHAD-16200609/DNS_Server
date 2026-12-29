#include "hfiles/server.hpp"
#include "hfiles/parser.hpp"
#include "hfiles/database.hpp"
#include "hfiles/response.hpp"
#include <iostream>
#include <vector>
#include <cstdint>
#include <stdexcept>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

namespace {

void printDNSRecords(
    const std::vector<const DNSRecord*>& records
) {
    if (records.empty()) {
        std::cout << "No matching DNS records found.\n";
        return;
    }

    for (const auto* record : records) {

        std::cout
            << "Name: " << record->name
            << " | Type: " << getTypeName(record->type)
            << " | Class: " << getClassName(record->recordClass)
            << " | TTL: " << record->ttl
            << " | IP: "
            << static_cast<int>(record->data[0]) << "."
            << static_cast<int>(record->data[1]) << "."
            << static_cast<int>(record->data[2]) << "."
            << static_cast<int>(record->data[3])
            << '\n';
    }
}

}

void runServer(uint16_t port) {

    int server_fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (server_fd == -1) {
        perror("socket");
        return;
    }

    sockaddr_in server_addr{};

    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(port);

    if (bind(
            server_fd,
            reinterpret_cast<sockaddr*>(&server_addr),
            sizeof(server_addr)
        ) == -1) {

        perror("bind");
        close(server_fd);
        return;
    }

    std::cout
        << "DNS server listening on UDP port "
        << port << "...\n";

    while (true) {

        sockaddr_in client_addr{};
        socklen_t client_addr_len = sizeof(client_addr);

        uint8_t buffer[4096]{};

        ssize_t bytes_received = recvfrom(
            server_fd,
            buffer,
            sizeof(buffer),
            0,
            reinterpret_cast<sockaddr*>(&client_addr),
            &client_addr_len
        );

        if (bytes_received == -1) {
            perror("recvfrom");
            continue;
        }

        try {

            size_t packetLength =
                static_cast<size_t>(bytes_received);

            char client_ip[INET_ADDRSTRLEN]{};

            inet_ntop(
                AF_INET,
                &client_addr.sin_addr,
                client_ip,
                sizeof(client_ip)
            );

            std::cout
                << "\nReceived " << bytes_received
                << " bytes from " << client_ip
                << ":" << ntohs(client_addr.sin_port)
                << '\n';

   

            DNSHeader header = parseDNSHeader(
                buffer,
                packetLength
            );

            std::cout << "\nDNS Header\n";

            std::cout << "ID: " << header.id << '\n';
            std::cout << "Flags: " << header.flags << '\n';
            std::cout << "Questions: " << header.qdCount << '\n';

           

            if (header.flags & 0x8000) {
                std::cout << "Received DNS response. Ignoring.\n";
                continue;
            }

          

            if (header.qdCount != 1) {
                std::cout << "Unsupported question count.\n";
                continue;
            }

           
            size_t offset = 12;

            DNSQuestion question = parseDNSQuestion(
                buffer,
                packetLength,
                offset
            );

            std::cout << "\nDNS Question\n";

            std::cout << "Domain: "
                      << question.qname << '\n';

            std::cout << "Type: "
                      << getTypeName(question.qtype)
                      << " (" << question.qtype << ")\n";

            std::cout << "Class: "
                      << getClassName(question.qclass)
                      << " (" << question.qclass << ")\n";

            
            auto matchingRecords = findMatchingRecords(question);

            std::cout << "\nDatabase Results\n";

            printDNSRecords(matchingRecords);

         
            std::vector<uint8_t> response = buildDNSResponse(
                buffer,
                offset,
                header,
                matchingRecords
            );

           

            ssize_t bytes_sent = sendto(
                server_fd,
                response.data(),
                response.size(),
                0,
                reinterpret_cast<sockaddr*>(&client_addr),
                client_addr_len
            );

            if (bytes_sent == -1) {
                perror("sendto");
                continue;
            }

            if (static_cast<size_t>(bytes_sent) != response.size()) {
                std::cerr << "Incomplete DNS response sent.\n";
                continue;
            }

            std::cout
                << "Sent " << bytes_sent
                << " bytes to " << client_ip
                << '\n';

        }
        catch (const std::exception& e) {

            std::cerr
                << "DNS parsing error: "
                << e.what() << '\n';
        }
    }

    close(server_fd);
}