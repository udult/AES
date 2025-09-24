cmake_minimum_required(VERSION 3.10)
project(AES LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test/bin)
 
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/test/bin)

add_library(AES STATIC 
	./src/AES_core.c
	./src/AES_modes.c
)

add_executable(block_cipher_test ./test/core/block_cipher.c)
add_executable(block_decipher_test ./test/core/block_decipher.c)
add_executable(key_expansion_test ./test/core/key_expansion.c)

add_executable(ECB_mode_test ./test/modes/ECB_mode.c)
add_executable(CBC_mode_test ./test/modes/CBC_mode.c)
add_executable(CFB_mode_test ./test/modes/CFB_mode.c)
add_executable(OFB_mode_test ./test/modes/OFB_mode.c)

set(TESTS
    block_cipher_test
    block_decipher_test 
    key_expansion_test
    ECB_mode_test
    CBC_mode_test
    CFB_mode_test
    OFB_mode_test
)

foreach(test ${TESTS})
	target_link_libraries(${test} AES)
endforeach()

add_custom_target(clean_up
	COMMAND ${CMAKE_COMMAND} -E remove ${CMAKE_BINARY_DIR}/Makefile
	COMMAND ${CMAKE_COMMAND} -E remove ${CMAKE_BINARY_DIR}/CMakeCache.txt
	COMMAND ${CMAKE_COMMAND} -E remove ${CMAKE_BINARY_DIR}/cmake_install.cmake
	COMMAND ${CMAKE_COMMAND} -E remove_directory ${CMAKE_BINARY_DIR}/CMakeFiles
)