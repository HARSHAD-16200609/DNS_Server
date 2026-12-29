# DNS Server in C++

A basic DNS server implemented from scratch in C++ using UDP sockets and manual DNS packet parsing and construction.

The project explores the internal workings of the Domain Name System (DNS), including binary packet formats, domain name encoding, resource records, DNS compression and UDP communication.

## Features

- UDP socket-based DNS server.
- DNS header parsing and construction.
- DNS question parsing.
- Domain name decoding.
- DNS compression pointer handling.
- In-memory DNS record database.
- Support for multiple A records per domain.
- DNS response construction from raw bytes.
- Network byte order serialization.
- Case-insensitive domain name lookup.

## Project Structure

```text
DNS-Server/
│
├── hfiles/
│   ├── codec.hpp
│   ├── database.hpp
│   ├── parser.hpp
│   ├── response.hpp
│   ├── server.hpp
│   └── types.hpp
│
├── src/
│   ├── codec.cpp
│   ├── database.cpp
│   ├── main.cpp
│   ├── parser.cpp
│   ├── response.cpp
│   └── server.cpp
│
├── .gitignore
├── CMakeLists.txt
└── README.md
```

## Architecture

The project separates networking, DNS protocol handling and database operations into independent components.

| Component | Responsibility |
|---|---|
| `codec` | Reading and writing integers in network byte order. |
| `parser` | Parsing DNS headers, questions and compressed domain names. |
| `database` | Maintaining DNS records and performing domain lookups. |
| `response` | Constructing DNS response packets. |
| `server` | Managing UDP sockets and handling client requests. |
| `main` | Application entry point. |

## DNS Records

The server currently uses a static in-memory database.

| Domain | Record Type | IP Address |
|---|---|---|
| dns.google | A | 8.8.8.8 |
| dns.google | A | 8.8.4.4 |
| one.one.one.one | A | 1.1.1.1 |
| harshad.local | A | 192.168.1.10 |

Multiple records can be associated with the same domain.

## Requirements

- Linux
- C++17 compatible compiler
- CMake
- `dig` for testing
- Wireshark (optional, for packet analysis)

## Building

Clone the repository:

```bash
git clone <repository-url>
cd DNS-Server
```

Configure the project:

```bash
cmake -S . -B build
```

Compile:

```bash
cmake --build build
```

## Running

Start the DNS server:

```bash
./build/dns_server
```

The server listens on:

```text
Protocol: UDP
Port: 5300
Address: 0.0.0.0
```

## Testing

Use `dig` to send DNS queries to the server.

### Query Google DNS

```bash
dig @127.0.0.1 -p 5300 dns.google A
```

Expected answers:

```text
dns.google. 300 IN A 8.8.8.8
dns.google. 300 IN A 8.8.4.4
```

### Query Cloudflare DNS

```bash
dig @127.0.0.1 -p 5300 one.one.one.one A
```

Expected answer:

```text
one.one.one.one. 300 IN A 1.1.1.1
```

### Query a custom domain

```bash
dig @127.0.0.1 -p 5300 harshad.local A
```

Expected answer:

```text
harshad.local. 300 IN A 192.168.1.10
```

## Packet Analysis

Wireshark can be used to inspect DNS queries and responses.

Since the server uses UDP port `5300` instead of the standard DNS port `53`, use the following display filter:

```text
udp.port == 5300
```

If Wireshark does not automatically recognize the packets as DNS, use **Analyze → Decode As** and select DNS for UDP port 5300.

Packet analysis helps visualize:

- DNS transaction IDs.
- DNS header flags.
- Question and Answer sections.
- Resource Record fields.
- DNS compression pointers.
- UDP source and destination ports.

## Concepts Explored

This project helped explore several networking and systems programming concepts:

- UDP socket programming.
- Client-server communication.
- Binary packet parsing.
- Network byte order (Big Endian).
- Bitwise operations.
- DNS message structure.
- DNS name compression.
- Resource Record encoding.
- C++ vectors, pointers and references.
- Modular C++ project organization.
- CMake-based compilation.

## Limitations

This is an educational implementation intended to understand DNS internals, not a production-ready DNS server.

Current limitations include:

- Supports IPv4 A records only.
- Supports one question per DNS query.
- Uses a static in-memory database.
- Does not implement recursive DNS resolution.
- Does not implement DNS over TCP.
- Does not implement the complete DNS error-handling specification.
- Does not implement DNSSEC.

## License

MIT License.