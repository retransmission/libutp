# Outputs of this harness go to <build>/tests/unit/bin, apart from the library's.
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/bin)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/bin)

add_library(utp_unit_test STATIC
    utp_test.c
    utp_test.h)

target_link_libraries(utp_unit_test
    PUBLIC
        libutp)

# One executable and one ctest test (unit.<name>) per test_*.c.
file(GLOB LIBUTP_TEST_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/test_*.c)
foreach(source IN LISTS LIBUTP_TEST_SOURCES)
    get_filename_component(name ${source} NAME_WE)
    add_executable(unit_${name} ${source})
    target_link_libraries(unit_${name} PRIVATE utp_unit_test)
    # Windows looks for a DLL in the working directory, so a shared build's tests run beside it.
    add_test(NAME unit.${name} COMMAND unit_${name} WORKING_DIRECTORY $<TARGET_FILE_DIR:libutp>)
    # each test runs in about a second, or five with sanitizers: a hung one fails rather than
    # holding up CI
    set_tests_properties(unit.${name} PROPERTIES TIMEOUT 30)
endforeach()
