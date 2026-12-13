
cmake_minimum_required(VERSION 3.20)

project(NetGuard
    VERSION 0.1.0
    DESCRIPTION "Adaptive Network Intrusion Detection System"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(
    NETGUARD_ENABLE_LIVE_CAPTURE
    "Enable live network packet capture"
    OFF
)

add_library(netguard_core STATIC
    src/pcap_reader.cpp
    src/traffic_aggregator.cpp
    src/behavior_profile.cpp
    src/anomaly_detector.cpp
    src/alert_formatter.cpp
    src/baseline_store.cpp
    src/baseline_persistence.cpp
    src/report_exporter.cpp
    src/dashboard_exporter.cpp
    src/live_capture.cpp
)

target_include_directories(netguard_core PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)

if(NETGUARD_ENABLE_LIVE_CAPTURE)

    find_path(PCAP_INCLUDE_DIR
        NAMES pcap.h pcap/pcap.h
        REQUIRED
    )

    find_library(PCAP_LIBRARY
        NAMES pcap wpcap
        REQUIRED
    )

    target_include_directories(
        netguard_core PRIVATE ${PCAP_INCLUDE_DIR}
    )

    target_link_libraries(
        netguard_core PRIVATE ${PCAP_LIBRARY}
    )

    target_compile_definitions(
        netguard_core PRIVATE NETGUARD_HAS_PCAP
    )

    if(WIN32)
        target_link_libraries(
            netguard_core PRIVATE ws2_32
        )
    endif()

endif()

add_executable(netguard src/main.cpp)

target_link_libraries(netguard PRIVATE netguard_core)

foreach(target netguard_core netguard)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /utf-8)
    else()
        target_compile_options(${target} PRIVATE
            -Wall
            -Wextra
            -Wpedantic
        )
    endif()
endforeach()
