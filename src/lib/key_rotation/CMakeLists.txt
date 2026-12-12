cmake_minimum_required(VERSION 3.16)
project(softhsm_keyrotation CXX)

if(NOT DEFINED BUILD_TESTS)
    option(BUILD_TESTS "Build key rotation tests" ON)
endif()

include(GNUInstallDirs)
find_package(Threads REQUIRED)
enable_testing()

add_library(${PROJECT_NAME} STATIC
            KeyRotation.cpp
            Sha256.cpp)
target_compile_definitions(${PROJECT_NAME} PRIVATE SOFTHSM_KEYROTATION_BUILD)
target_include_directories(${PROJECT_NAME}
                           PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(${PROJECT_NAME} PUBLIC Threads::Threads)
if(COMPILE_OPTIONS)
    target_compile_options(${PROJECT_NAME} PRIVATE ${COMPILE_OPTIONS})
endif()

add_executable(key_rotation_tool key_rotation_tool.cpp)
target_link_libraries(key_rotation_tool PRIVATE ${PROJECT_NAME})
if(COMPILE_OPTIONS)
    target_compile_options(key_rotation_tool PRIVATE ${COMPILE_OPTIONS})
endif()

if(BUILD_TESTS)
    add_subdirectory(test)
endif()

install(TARGETS ${PROJECT_NAME} key_rotation_tool
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}/softhsm
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES KeyRotation.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/softhsm)
