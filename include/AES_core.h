/*
 * AES_core.h - AES algorithm core implementation header file
 * Contains minimal set of funcs for AES single block encryption/decryption proc
 *
 * Provides:
 * - AES Key expansion algorithm
 * - Single block AES encrypt
 * - Single block AES decrypt
 *
 * Supports all standart AES key sizes (128, 192, 256-bits)
 *
 * !!! WARNING: represented funcs DOES NOT provide data validation!
 * !!! Make sure your data (according to AES standart) is correct before you pass it!
 */

#ifndef AES_CORE_H
#define AES_CORE_H

#include <stdint.h>

/*
 * Encrypts a single 128-bit block using AES algorithm
 * Performs complete AES encryption on a single block of data
 *
 * Params:
 * - [in] - incoming data block pointer
 * - [Nr] - number of AES rounds
 * - [words] - expanded round keys array pointer
 *
 * Returns: encrypted data block pointer
 * Allocates 16 bytes block data
 * Requires manual cleaning of the returned pointer
 */
uint8_t *encrypt_block(uint8_t *in, int Nr, uint32_t *words);

/*
 * Decrypts a single 128-bit block using AES algorithm
 * Performs complete AES decryption on a single block of data
 *
 * Params:
 * - [in] - incoming data block pointer
 * - [Nr] - number of AES rounds
 * - [words] - expanded round keys array pointer
 *
 * Returns: decrypted data block pointer
 * Allocates 16 bytes block data
 * Requires manual cleaning of the returned pointer
 */
uint8_t *decrypt_block(uint8_t *in, int Nr, uint32_t *words);

/*
 * Expands given key into round keys array
 *
 * Params:
 * - [key] - original key pointer
 * - [key_size_bits] - key size in bits (128, 192 or 256)
 *
 * Return: expanded round keys array pointer
 * Allocates round keys array
 * Requires manual cleaning of the returned pointer
 */
uint32_t *key_expansion(uint8_t *key, size_t key_size_bits);

#endif /* AES_CORE_H */