/*
 * AES_modes.h - AES encryption/decryption modes header file
 * Contains set of funcs for AES modes encryption/decryption proc
 *
 * Provides:
 * - AES Electronic Code Book mode encyption/decryption
 * - AES Cipher Block Chaining mode encyption/decryption
 * - AES Cipher Feedback 128 mode encyption/decryption
 * - AES Output Feedback mode encyption/decryption 
 *
 * Supports all standart AES key sizes (128, 192, 256-bits)
 *
 * !!! WARNING: represented funcs DOES NOT provide data validation!
 * !!! Make sure your data (according to AES standart) is correct before you pass it!
 * !!! Padding is also NOT provided! You have to do it yourself!
 */

#ifndef AES_MODES_H
#define AES_MODES_H

#include <stdint.h>

/* 
 * AES Electronic Code Book module (ECB)
 * Returns a pointer to an encrypted/decrypted data
 * Requires manual cleaning of the returned pointer
 */
uint8_t *AES_ECB_encrypt(uint8_t *plaintext, uint8_t *key, size_t text_size, size_t key_size);
uint8_t *AES_ECB_decrypt(uint8_t *ciphertext, uint8_t *key, size_t text_size, size_t key_size);

/* 
 * AES Cipher Block Chaining module (CBC)
 * Returns a pointer to an encrypted/decrypted data
 * Requires manual cleaning of the returned pointer
 */
uint8_t *AES_CBC_encrypt(uint8_t *plaintext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size);
uint8_t *AES_CBC_decrypt(uint8_t *ciphertext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size);

/* 
 * AES Cipher Feedback 128 module (CFB 128)
 * Returns a pointer to an encrypted/decrypted data
 * Requires manual cleaning of the returned pointer
 */
uint8_t *AES_CFB128_encrypt(uint8_t *plaintext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size);
uint8_t *AES_CFB128_decrypt(uint8_t *ciphertext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size);

/* 
 * AES Output Feedback module (OFB)
 * Returns a pointer to an encrypted/decrypted data
 * Requires manual cleaning of the returned pointer
 */
uint8_t *AES_OFB_encrypt(uint8_t *plaintext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size);
uint8_t *AES_OFB_decrypt(uint8_t *ciphertext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size);

#endif /* AES_MODES_H */