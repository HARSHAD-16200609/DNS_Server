#include <iostream>
#include <cstring>
#include <unistd.h>
#include <arpa/inet.h>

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
            &client_addr_len
        );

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
            sizeof(client_ip)
        );

        std::cout << "Received " << bytes_received
                  << " bytes from " << client_ip
                  << ":" << ntohs(client_addr.sin_port)
                  << std::endl;
                  std::cout<< "Data: ";
    
    }

    close(server_fd);

    return 0;
}