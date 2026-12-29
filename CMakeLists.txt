cmake_minimum_required(VERSION 3.16)

project(DNSServer
    VERSION 1.0
    DESCRIPTION "A basic DNS server implemented in C++"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(dns_server
    src/main.cpp
    src/server.cpp
    src/codec.cpp
    src/parser.cpp
    src/database.cpp
    src/response.cpp
)

target_include_directories(dns_server
    PRIVATE
        ${PROJECT_SOURCE_DIR}
)

target_compile_options(dns_server
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
)