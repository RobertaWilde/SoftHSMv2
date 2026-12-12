cmake_minimum_required(VERSION 3.16)
project(key_rotation_tests CXX)

find_package(Threads REQUIRED)
enable_testing()

add_executable(${PROJECT_NAME} KeyRotationTests.cpp)
target_link_libraries(${PROJECT_NAME} PRIVATE softhsm_keyrotation)
if(COMPILE_OPTIONS)
    target_compile_options(${PROJECT_NAME} PRIVATE ${COMPILE_OPTIONS})
endif()

add_test(NAME key_rotation_tests COMMAND key_rotation_tests)
