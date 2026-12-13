
cmake_minimum_required(VERSION 3.20)

project(NetGuard
    VERSION 0.1.0
    DESCRIPTION "Adaptive Network Intrusion Detection System"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(netguard src/main.cpp)

if(MSVC)
    target_compile_options(netguard PRIVATE /W4)
else()
    target_compile_options(netguard PRIVATE
        -Wall
        -Wextra
        -Wpedantic
    )
endif()
