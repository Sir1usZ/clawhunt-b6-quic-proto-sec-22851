cmake_minimum_required(VERSION 3.16)
project(quic_proto_sec LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(QUIC_ENABLE_SANITIZERS "Build with ASan and UBSan" ON)

add_library(quic_proto STATIC
    src/quic_varint.c
    src/quic_crypto_stream.c
    src/quic_conn_sm.c
)

target_include_directories(quic_proto PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(quic_proto PRIVATE -Wall -Wextra -Werror -Wpedantic)

if(QUIC_ENABLE_SANITIZERS)
    target_compile_options(quic_proto PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer -g)
    target_link_options(quic_proto PUBLIC -fsanitize=address,undefined)
endif()

enable_testing()

add_executable(test_functional tests_c/test_functional.c)
target_link_libraries(test_functional PRIVATE quic_proto)
target_compile_options(test_functional PRIVATE -Wall -Wextra -Werror -g)
add_test(NAME quic_functional COMMAND test_functional)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests_c/test_security_poc.c")
    add_executable(test_security_poc tests_c/test_security_poc.c)
    target_link_libraries(test_security_poc PRIVATE quic_proto)
    target_compile_options(test_security_poc PRIVATE -Wall -Wextra -Werror -g)
    add_test(NAME quic_security_poc COMMAND test_security_poc)
endif()
