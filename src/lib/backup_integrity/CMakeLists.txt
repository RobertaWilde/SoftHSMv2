# KeyBackupIntegrity - backup/restore integrity verification component.
#
# This CMake file is usable standalone:
#   cmake -S src/lib/backup_integrity -B /tmp/kbi-build -DKBI_BUILD_TESTS=ON
#   cmake --build /tmp/kbi-build -j
# and is also added as a subdirectory by the SoftHSM top-level build.

cmake_minimum_required(VERSION 3.10)
project(softhsm_backup_integrity CXX)

include(GNUInstallDirs)

option(KBI_BUILD_TESTS "Build KeyBackupIntegrity tests" OFF)
option(KBI_BUILD_CLI "Build kbi_tool command line" ON)
option(KBI_WITH_OPENSSL "Build the OpenSSL real-key-pair scenarios" ON)

set(KBI_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/KeyBackupIntegrity.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DirectoryRestoreSink.cpp
)

add_library(softhsm_backup_integrity STATIC ${KBI_SOURCES})
target_include_directories(softhsm_backup_integrity PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)
set_target_properties(softhsm_backup_integrity PROPERTIES
    CXX_STANDARD 11
    CXX_STANDARD_REQUIRED ON
    POSITION_INDEPENDENT_CODE ON
)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(softhsm_backup_integrity PRIVATE -Wall -Wextra)
endif()
find_package(Threads REQUIRED)
target_link_libraries(softhsm_backup_integrity PUBLIC Threads::Threads)

if(KBI_BUILD_CLI)
    add_executable(kbi_tool ${CMAKE_CURRENT_SOURCE_DIR}/kbi_tool.cpp)
    target_link_libraries(kbi_tool PRIVATE softhsm_backup_integrity)
    set_target_properties(kbi_tool PROPERTIES CXX_STANDARD 11 CXX_STANDARD_REQUIRED ON)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(kbi_tool PRIVATE -Wall -Wextra)
    endif()
endif()

if(KBI_BUILD_TESTS)
    enable_testing()
    set(KBI_TEST_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/test/BackupIntegrityTests.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/test/OpenSslKeyScenarios.cpp
    )
    add_executable(backup_integrity_tests ${KBI_TEST_SOURCES})
    target_link_libraries(backup_integrity_tests PRIVATE softhsm_backup_integrity)
    set_target_properties(backup_integrity_tests PROPERTIES
        CXX_STANDARD 11
        CXX_STANDARD_REQUIRED ON
    )
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(backup_integrity_tests PRIVATE -Wall -Wextra)
    endif()
    target_compile_definitions(backup_integrity_tests PRIVATE
        KBI_TOOL_BINARY="${CMAKE_BINARY_DIR}/kbi_tool"
    )
    if(KBI_WITH_OPENSSL)
        find_package(OpenSSL QUIET)
        if(OpenSSL_FOUND)
            target_compile_definitions(backup_integrity_tests PRIVATE KBI_WITH_OPENSSL=1)
            target_include_directories(backup_integrity_tests PRIVATE ${OPENSSL_INCLUDE_DIR})
            target_link_libraries(backup_integrity_tests PRIVATE OpenSSL::Crypto)
            message(STATUS "KeyBackupIntegrity: OpenSSL key scenarios enabled")
        else()
            message(STATUS "KeyBackupIntegrity: OpenSSL not found, key scenarios skipped")
        endif()
    endif()
    add_test(NAME backup_integrity_tests COMMAND backup_integrity_tests)
endif()

install(TARGETS softhsm_backup_integrity
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}/softhsm
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}/softhsm)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/KeyBackupIntegrity.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/softhsm)
