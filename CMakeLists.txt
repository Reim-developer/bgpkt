cmake_minimum_required(VERSION 3.16)
project(bgpkt VERSION 0.5.0 LANGUAGES C CXX)

add_library(bgpkt src/alloc.c src/error.c src/version.c src/msg.c
    src/decode.c src/open.c src/update.c src/encode.c src/route_refresh.c
    src/mp.c src/mp_families.c src/bgpls.c)
target_include_directories(bgpkt PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_compile_features(bgpkt PUBLIC c_std_99)
if(MSVC)
    target_compile_options(bgpkt PRIVATE /W4 /WX)
else()
    target_compile_options(bgpkt PRIVATE -Wall -Wextra -Werror)
endif()
if(MSVC)
    # strerror/printf are ISO C; MSVC deprecates some CRT calls as C4996.
    target_compile_definitions(bgpkt PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()

include(GNUInstallDirs)
install(TARGETS bgpkt
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

option(BGPKT_BUILD_EXAMPLES "Build bgpkt examples" ON)

if(BGPKT_BUILD_EXAMPLES)
    add_executable(bgpkt-dump examples/bgpkt-dump.c)
    target_link_libraries(bgpkt-dump PRIVATE bgpkt)
    if(MSVC)
        target_compile_options(bgpkt-dump PRIVATE /W4 /WX)
    else()
        target_compile_options(bgpkt-dump PRIVATE -Wall -Wextra -Werror)
    endif()
    if(MSVC)
        target_compile_definitions(bgpkt-dump PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
endif()

option(BGPKT_BUILD_BENCHMARK "Build the bgpkt benchmark" ON)

if(BGPKT_BUILD_BENCHMARK)
    # Decode+encode round-trip throughput on realistic UPDATE
    # streams. Baseline only: run it from a Release build (see
    # bench/README.md). Plain ISO C99, so it builds on MSVC too.
    add_executable(bgpkt-bench bench/bgpkt-bench.c)
    target_link_libraries(bgpkt-bench PRIVATE bgpkt)
    if(MSVC)
        target_compile_options(bgpkt-bench PRIVATE /W4 /WX)
    else()
        target_compile_options(bgpkt-bench PRIVATE -Wall -Wextra -Werror)
    endif()
    if(MSVC)
        target_compile_definitions(bgpkt-bench PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
endif()

option(BGPKT_BUILD_TESTS "Build bgpkt tests" ON)

if(BGPKT_BUILD_TESTS)
    include(FetchContent)
    FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    # For Windows: prevent overriding the parent project's compiler/linker settings.
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)

    enable_testing()

    set(CMAKE_CXX_STANDARD 17)
    set(CMAKE_CXX_STANDARD_REQUIRED ON)
    set(CMAKE_CXX_EXTENSIONS OFF)

    add_executable(bgpkt_tests
        tests/test_decode.cxx
        tests/test_open.cxx
        tests/test_update.cxx
        tests/test_encode.cxx
        tests/test_adversarial.cxx
        tests/test_route_refresh.cxx
        tests/test_mp.cxx
        tests/test_mp_families.cxx
        tests/test_bgpls.cxx
        tests/test_labeled.cxx
        tests/test_rtc.cxx
        tests/test_hardening.cxx
    )
    target_link_libraries(bgpkt_tests PRIVATE bgpkt GTest::gtest_main)
    if(MSVC)
        target_compile_options(bgpkt_tests PRIVATE /W4 /WX)
    else()
        target_compile_options(bgpkt_tests PRIVATE -Wall -Wextra -Werror)
    endif()
    if(MSVC)
        target_compile_definitions(bgpkt_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()

    include(GoogleTest)
    gtest_discover_tests(bgpkt_tests)

    # bgpkt-dump output: decode a KEEPALIVE given as hex.
    add_test(NAME dump_keepalive
        COMMAND bgpkt-dump ffffffffffffffffffffffffffffffff001304)
    set_tests_properties(dump_keepalive PROPERTIES
        PASS_REGULAR_EXPRESSION "KEEPALIVE")

    # bgpkt-dump output: decode an MP_REACH_NLRI UPDATE given as hex.
    add_test(NAME dump_mp_reach_v6
        COMMAND bgpkt-dump ffffffffffffffffffffffffffffffff004a0200000033400101004002060202fde9fdea800e230002011020010db8000000000000000000000001003020010db800013020010db80002)
    set_tests_properties(dump_mp_reach_v6 PROPERTIES
        PASS_REGULAR_EXPRESSION "MP_REACH_NLRI afi=2 safi=1")

    # Corpus replay: the same seeds the libFuzzer target uses, run as an
    # ordinary test on every platform. The file list is enumerated at
    # configure time and passed as arguments, so the runner needs no
    # directory listing (plain ISO C99, MSVC-safe).
    add_executable(bgpkt_corpus_replay fuzz/corpus_replay.c)
    target_link_libraries(bgpkt_corpus_replay PRIVATE bgpkt)
    if(MSVC)
        target_compile_options(bgpkt_corpus_replay PRIVATE /W4 /WX)
    else()
        target_compile_options(bgpkt_corpus_replay PRIVATE -Wall -Wextra -Werror)
    endif()
    if(MSVC)
        target_compile_definitions(bgpkt_corpus_replay PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()

    file(GLOB DECODE_CORPUS_FILES LIST_DIRECTORIES false
        "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/*")
    add_test(NAME corpus_replay
        COMMAND bgpkt_corpus_replay ${DECODE_CORPUS_FILES})

    # Differential test against rustbgpd-wire 0.23.0 (see
    # tools/differential/). The script builds the Rust oracle with
    # cargo; when the crate cannot be fetched it prints SKIP and
    # exits 0, so an offline tree stays green while the manual
    # verification run records the real result. Unix-only: the
    # script is bash, and push-files lands files mode 100644, so
    # invoke it through bash instead of executing it directly.
    if(NOT WIN32)
        add_test(NAME differential
            COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tools/differential/run_diff.sh
                ${CMAKE_CURRENT_SOURCE_DIR}
                ${CMAKE_CURRENT_BINARY_DIR})
    endif()
endif()

option(BGPKT_FUZZING "Build libFuzzer targets (clang with libFuzzer only)" OFF)

if(BGPKT_FUZZING)
    # Apple Clang ships no libFuzzer, MSVC has none, and GCC has none:
    # a live fuzzer is only practical on Linux CI with clang.
    if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR "BGPKT_FUZZING requires clang with libFuzzer")
    endif()

    # Instrument the library itself: the fuzzer needs ASan and coverage
    # instrumentation of the code under test, and every consumer of the
    # static library links the ASan runtime (without the fuzzer main,
    # so tests and examples still link when built in fuzzing mode).
    target_compile_options(bgpkt PRIVATE -fsanitize=fuzzer,address)
    target_link_options(bgpkt INTERFACE -fsanitize=address)

    add_executable(fuzz_decode fuzz/fuzz_decode.c)
    target_link_libraries(fuzz_decode PRIVATE bgpkt)
    target_compile_options(fuzz_decode PRIVATE -Wall -Wextra -Werror
        -fsanitize=fuzzer,address)
    target_link_options(fuzz_decode PRIVATE -fsanitize=fuzzer,address)
endif()
