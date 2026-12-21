cmake_minimum_required(VERSION 3.16)
project(AuthlyX_SDK VERSION 3.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Threads REQUIRED)

add_executable(authlyx_c_example c/main.c)
target_include_directories(authlyx_c_example PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/c")
target_link_libraries(authlyx_c_example PRIVATE Threads::Threads)

add_executable(authlyx_cpp_example cpp/main.cpp)
target_include_directories(authlyx_cpp_example PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/cpp" "${CMAKE_CURRENT_SOURCE_DIR}/c")
target_link_libraries(authlyx_cpp_example PRIVATE Threads::Threads)

if(WIN32)
  target_link_libraries(authlyx_c_example PRIVATE winhttp bcrypt crypt32 advapi32 user32 shell32)
  target_link_libraries(authlyx_cpp_example PRIVATE winhttp bcrypt crypt32 advapi32 user32 shell32)
else()
  find_package(OpenSSL REQUIRED)
  find_package(CURL REQUIRED)
  target_link_libraries(authlyx_c_example PRIVATE OpenSSL::Crypto CURL::libcurl)
  target_link_libraries(authlyx_cpp_example PRIVATE OpenSSL::Crypto CURL::libcurl)
endif()
