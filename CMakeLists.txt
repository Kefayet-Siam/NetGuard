
cmake_minimum_required(VERSION 3.20)

project(NetGuard
    VERSION 0.1.0
    DESCRIPTION "Adaptive Network Intrusion Detection System"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(netguard_core STATIC
    src/pcap_reader.cpp
    src/traffic_aggregator.cpp
    src/behavior_profile.cpp
    src/anomaly_detector.cpp
    src/alert_formatter.cpp
    src/baseline_store.cpp
    src/baseline_persistence.cpp
    src/report_exporter.cpp
)

target_include_directories(netguard_core PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)

add_executable(netguard src/main.cpp)

target_link_libraries(netguard PRIVATE netguard_core)

foreach(target netguard_core netguard)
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
