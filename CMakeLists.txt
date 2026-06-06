cmake_minimum_required(VERSION 3.16)
project(spidermap VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(SP_ENABLE_TESTS "Enable test suite" ON)
option(SP_ENABLE_PLUGINS "Enable plugin system" ON)
option(SP_ENABLE_WEBSOCKET "Enable WebSocket push" ON)
option(SP_BUILD_SHARED "Build shared library" ON)
option(SP_BUILD_STATIC "Build static library" ON)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra -Werror -pedantic)
    add_compile_options(-Wno-unused-parameter -Wno-unused-function)
    if(CMAKE_BUILD_TYPE STREQUAL "Release")
        add_compile_options(-O3 -march=native)
    endif()
endif()

find_package(Threads REQUIRED)

set(SP_SOURCES
    src/util/pool.c
    src/util/ring_buffer.c
    src/util/hash.c
    src/util/log.c
    src/util/string.c
    src/util/bloom_filter.c
    src/core/config.c
    src/core/engine.c
    src/core/scanner.c
    src/core/target.c
    src/net/raw_socket.c
    src/net/packet.c
    src/net/capture.c
    src/net/interface.c
    src/net/arp.c
    src/net/dns.c
    src/net/tcp_stack.c
    src/scan/syn_scan.c
    src/scan/connect_scan.c
    src/scan/ack_scan.c
    src/scan/stealth_scan.c
    src/scan/udp_scan.c
    src/scan/sctp_scan.c
    src/scan/idle_scan.c
    src/scan/icmp_scan.c
    src/scan/host_discover.c
    src/scan/permutation.c
    src/analysis/service_detect.c
    src/analysis/banner_grab.c
    src/analysis/os_fingerprint.c
    src/analysis/tls_analyze.c
    src/analysis/vuln_check.c
    src/timing/congestion.c
    src/timing/rtt.c
    src/timing/rate_limit.c
    src/output/json_output.c
    src/output/xml_output.c
    src/output/csv_output.c
    src/output/text_output.c
    src/output/stream_output.c
    src/push/websocket.c
    src/push/http_callback.c
    src/push/tcp_stream.c
    src/push/webhook.c
    src/topology/mapper.c
    src/topology/graph.c
    src/topology/visualize.c
    src/plugin/loader.c
    src/plugin/registry.c
    src/plugin/api.c
)

if(SP_BUILD_SHARED)
    add_library(spidermap_shared SHARED ${SP_SOURCES})
    target_include_directories(spidermap_shared PUBLIC include)
    target_link_libraries(spidermap_shared PUBLIC Threads::Threads dl)
    set_target_properties(spidermap_shared PROPERTIES OUTPUT_NAME spidermap)
    set_target_properties(spidermap_shared PROPERTIES VERSION ${PROJECT_VERSION})
endif()

if(SP_BUILD_STATIC)
    add_library(spidermap_static STATIC ${SP_SOURCES})
    target_include_directories(spidermap_static PUBLIC include)
    target_link_libraries(spidermap_static PUBLIC Threads::Threads dl)
    set_target_properties(spidermap_static PROPERTIES OUTPUT_NAME spidermap)
endif()

add_executable(spidermap src/main.c)
target_include_directories(spidermap PRIVATE include)
target_link_libraries(spidermap PRIVATE spidermap_static)

if(SP_ENABLE_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

install(TARGETS spidermap RUNTIME DESTINATION bin)
install(TARGETS spidermap_shared LIBRARY DESTINATION lib)
install(TARGETS spidermap_static ARCHIVE DESTINATION lib)
install(DIRECTORY include/spidermap DESTINATION include)
