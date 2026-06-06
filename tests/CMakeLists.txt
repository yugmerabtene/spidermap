enable_testing()

set(TEST_INCLUDE_DIRS
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
)

set(TEST_LINK_LIBS spidermap_static)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wno-unused-function)
endif()

add_executable(test_packet unit/test_packet.c)
target_include_directories(test_packet PRIVATE ${TEST_INCLUDE_DIRS})
target_link_libraries(test_packet PRIVATE ${TEST_LINK_LIBS})
add_test(NAME unit_test_packet COMMAND test_packet)

add_executable(test_scanner unit/test_scanner.c)
target_include_directories(test_scanner PRIVATE ${TEST_INCLUDE_DIRS})
target_link_libraries(test_scanner PRIVATE ${TEST_LINK_LIBS})
add_test(NAME unit_test_scanner COMMAND test_scanner)

add_executable(test_timing unit/test_timing.c)
target_include_directories(test_timing PRIVATE ${TEST_INCLUDE_DIRS})
target_link_libraries(test_timing PRIVATE ${TEST_LINK_LIBS})
add_test(NAME unit_test_timing COMMAND test_timing)

add_executable(test_util unit/test_util.c)
target_include_directories(test_util PRIVATE ${TEST_INCLUDE_DIRS})
target_link_libraries(test_util PRIVATE ${TEST_LINK_LIBS})
add_test(NAME unit_test_util COMMAND test_util)

add_executable(test_full_scan integration/test_full_scan.c)
target_include_directories(test_full_scan PRIVATE ${TEST_INCLUDE_DIRS})
target_link_libraries(test_full_scan PRIVATE ${TEST_LINK_LIBS})
add_test(NAME integration_test_full_scan COMMAND test_full_scan)
set_tests_properties(integration_test_full_scan PROPERTIES TIMEOUT 120)

add_executable(bench_scanner benchmark/bench_scanner.c)
target_include_directories(bench_scanner PRIVATE ${TEST_INCLUDE_DIRS})
target_link_libraries(bench_scanner PRIVATE ${TEST_LINK_LIBS})
add_test(NAME benchmark_scanner COMMAND bench_scanner)
set_tests_properties(benchmark_scanner PROPERTIES TIMEOUT 300)

if(CMAKE_C_COMPILER_ID MATCHES "GNU")
    find_program(LCOV_PATH lcov)
    find_program(GENHTML_PATH genhtml)
    if(LCOV_PATH AND GENHTML_PATH)
        set(COVERAGE_DIR ${CMAKE_BINARY_DIR}/coverage)
        add_custom_target(coverage
            COMMAND ${LCOV_PATH} --capture --directory ${CMAKE_BINARY_DIR}
                --output-file ${COVERAGE_DIR}/coverage.info --ignore-errors mismatch
            COMMAND ${LCOV_PATH} --remove ${COVERAGE_DIR}/coverage.info
                '/usr/*' '*/tests/*'
                --output-file ${COVERAGE_DIR}/coverage_clean.info --ignore-errors unused
            COMMAND ${GENHTML_PATH} ${COVERAGE_DIR}/coverage_clean.info
                --output-directory ${COVERAGE_DIR}/html --ignore-errors source
            COMMAND echo "Coverage report: ${COVERAGE_DIR}/html/index.html"
            WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
            COMMENT "Generating code coverage report"
        )
    endif()
endif()
