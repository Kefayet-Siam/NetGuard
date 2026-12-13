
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

    find_package(Threads REQUIRED)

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
        netguard_core PRIVATE
        ${PCAP_LIBRARY}
        Threads::Threads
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

target_link_libraries(
    netguard PRIVATE netguard_core
)

set(netguard_targets netguard_core netguard)

include(CTest)

if(BUILD_TESTING)

    add_executable(
        netguard_tests
        tests/functional_tests.cpp
    )

    target_link_libraries(
        netguard_tests PRIVATE netguard_core
    )

    list(APPEND netguard_targets netguard_tests)

    add_test(
        NAME netguard_functional
        COMMAND netguard_tests
    )

    set_tests_properties(
        netguard_functional
        PROPERTIES FIXTURES_SETUP sample_data
    )

    add_test(
        NAME netguard_version
        COMMAND netguard --version
    )

    add_test(
        NAME netguard_cli_learn
        COMMAND netguard learn
            test-artifacts/cli.dat
            test-artifacts/trusted.pcap
            192.168.1.105
    )

    set_tests_properties(
        netguard_cli_learn
        PROPERTIES
            FIXTURES_REQUIRED sample_data
            FIXTURES_SETUP cli_baseline
    )

    add_test(
        NAME netguard_cli_report
        COMMAND netguard report
            test-artifacts/cli.dat
            test-artifacts/observed.pcap
            test-artifacts/cli-report
            192.168.1.105
    )

    set_tests_properties(
        netguard_cli_report
        PROPERTIES FIXTURES_REQUIRED cli_baseline
    )

    add_test(
        NAME netguard_cli_discovery
        COMMAND netguard discover
            test-artifacts/trusted.pcap
            192.168.1.0/24
    )

    set_tests_properties(
        netguard_cli_discovery
        PROPERTIES
            FIXTURES_REQUIRED sample_data
            PASS_REGULAR_EXPRESSION
            "Observed IP addresses: 1"
    )

endif()

foreach(target ${netguard_targets})

    if(MSVC)
        target_compile_options(${target} PRIVATE
            /W4
            /utf-8
        )
    else()
        target_compile_options(${target} PRIVATE
            -Wall
            -Wextra
            -Wpedantic
        )
    endif()

endforeach()
