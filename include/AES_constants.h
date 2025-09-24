/*
 * AES_constants.h - AES size constants
 *
 * Provides:
 * - AES block size constants
 * - AES key size bit constants
 * - AES key size byte constants
 * - AES round num constants
 */

#ifndef AES_CONSTANTS_H
#define AES_CONSTANTS_H

#define AES_BLOCK_ROWS 4 			/* AES block rows count */
#define AES_BLOCK_COLS 4 			/* AES block columns count */
#define AES_BLOCK_SIZE 16			/* AES block size in bytes */

#define AES_128_KEY_SIZE_BYTES 16	/* AES-128 key size in bytes */
#define AES_192_KEY_SIZE_BYTES 24	/* AES-192 key size in bytes */
#define AES_256_KEY_SIZE_BYTES 32 	/* AES-256 key size in bytes */

#define AES_128_KEY_SIZE_BITS 128	/* AES-128 key size in bits */
#define AES_192_KEY_SIZE_BITS 192	/* AES-192 key size in bits */
#define AES_256_KEY_SIZE_BITS 256 	/* AES-256 key size in bits */

#define AES_128_ROUNDS 10			/* AES-128 rounds count */
#define AES_192_ROUNDS 12 			/* AES-192 rounds count */
#define AES_256_ROUNDS 14 			/* AES-256 rounds count */

#endif /* AES_CONSTANTS_H */