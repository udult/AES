// CFB128 module test
// Reference data is taken from "NIST SP 800-38A 2001 ED"
#include <stdio.h>
#include <stdlib.h>
#include "../../include/AES_modes.h"
#include "../../include/AES_constants.h"

int main()
{
	uint8_t iv[] = {
		0x00, 0x01, 0x02, 0x03,
		0x04, 0x05, 0x06, 0x07, 
		0x08, 0x09, 0x0a, 0x0b, 
		0x0c, 0x0d, 0x0e, 0x0f 
	};

	uint8_t key128[] = {
		0x2b, 0x7e, 0x15, 0x16, 
		0x28, 0xae, 0xd2, 0xa6, 
		0xab, 0xf7, 0x15, 0x88, 
		0x09, 0xcf, 0x4f, 0x3c
	};

	uint8_t key192[] = {
		0x8e, 0x73, 0xb0, 0xf7, 
		0xda, 0x0e, 0x64, 0x52, 
		0xc8, 0x10, 0xf3, 0x2b, 
		0x80, 0x90, 0x79, 0xe5, 
		0x62, 0xf8, 0xea, 0xd2, 
		0x52, 0x2c, 0x6b, 0x7b
	};

	uint8_t key256[] = {
		0x60, 0x3d, 0xeb, 0x10, 
		0x15, 0xca, 0x71, 0xbe, 
		0x2b, 0x73, 0xae, 0xf0, 
		0x85, 0x7d, 0x77, 0x81,
		0x1f, 0x35, 0x2c, 0x07, 
		0x3b, 0x61, 0x08, 0xd7, 
		0x2d, 0x98, 0x10, 0xa3, 
		0x09, 0x14, 0xdf, 0xf4 
	};
	
	uint8_t plaintext[] = {
		0x6b, 0xc1, 0xbe, 0xe2, 
		0x2e, 0x40, 0x9f, 0x96, 
		0xe9, 0x3d, 0x7e, 0x11, 
		0x73, 0x93, 0x17, 0x2a,
		0xae, 0x2d, 0x8a, 0x57, 
		0x1e, 0x03, 0xac, 0x9c, 
		0x9e, 0xb7, 0x6f, 0xac, 
		0x45, 0xaf, 0x8e, 0x51,
		0x30, 0xc8, 0x1c, 0x46, 
		0xa3, 0x5c, 0xe4, 0x11, 
		0xe5, 0xfb, 0xc1, 0x19, 
		0x1a, 0x0a, 0x52, 0xef,
		0xf6, 0x9f, 0x24, 0x45, 
		0xdf, 0x4f, 0x9b, 0x17, 
		0xad, 0x2b, 0x41, 0x7b, 
		0xe6, 0x6c, 0x37, 0x10,
	};

	size_t text_size = 64;

	printf("Plaintext:");
	for (int i = 0; i < text_size; i++)
	{
		if (i % 4 == 0) printf("\n");
		if (i % 16 == 0) printf("\n");
		printf("%02x ", plaintext[i]);
	}

	/* 128-bit key */

	uint8_t *ciphertext = AES_CFB128_encrypt(plaintext, key128, iv, text_size, AES_128_KEY_SIZE_BYTES);
	if (!ciphertext)
	{
		printf("AES-128 CFB128 encryption failed\n");
		return 1;
	}

	printf("\n\nAES-128 CFB128 Encrypted:");
	for (int i = 0; i < text_size; i++)
	{
		if (i % 4 == 0) printf("\n");
		if (i % 16 == 0) printf("\n");
		printf("%02x ", ciphertext[i]);
	}

	uint8_t *deciphertext = AES_CFB128_decrypt(ciphertext, key128, iv, text_size, AES_128_KEY_SIZE_BYTES);
	if (!deciphertext)
	{
		printf("AES-128 CFB128 decryption failed\n");
		free(ciphertext);
		return 1;
	}

	printf("\n\nAES-128 CFB128 Decrypted:");
	for (int i = 0; i < text_size; i++)
	{
		if (i % 4 == 0) printf("\n");
		if (i % 16 == 0) printf("\n");
		printf("%02x ", deciphertext[i]);
	}

	free(deciphertext);
	free(ciphertext);

	/* 192-bit key */

	uint8_t *ciphertext1 = AES_CFB128_encrypt(plaintext, key192, iv, text_size, AES_192_KEY_SIZE_BYTES);
	if (!ciphertext1)
	{
		printf("AES-192 CFB128 encryption failed\n");
		return 1;
	}

	printf("\n\nAES-192 CFB128 Encrypted:");
	for (int i = 0; i < text_size; i++)
	{
		if (i % 4 == 0) printf("\n");
		if (i % 16 == 0) printf("\n");
		printf("%02x ", ciphertext1[i]);
	}

	uint8_t *deciphertext1 = AES_CFB128_decrypt(ciphertext1, key192, iv, text_size, AES_192_KEY_SIZE_BYTES);
	if (!deciphertext1)
	{
		printf("AES-192 CFB128 decryption failed\n");
		free(ciphertext1);
		return 1;
	}

	printf("\n\nAES-192 CFB128 Decrypted:");
	for (int i = 0; i < text_size; i++)
	{
		if (i % 4 == 0) printf("\n");
		if (i % 16 == 0) printf("\n");
		printf("%02x ", deciphertext1[i]);
	}

	free(deciphertext1);
	free(ciphertext1);

	/* 256-bit key */

	uint8_t *ciphertext2 = AES_CFB128_encrypt(plaintext, key256, iv, text_size, AES_256_KEY_SIZE_BYTES);
	if (!ciphertext2)
	{
		printf("AES-256 CFB128 encryption failed\n");
		return 1;
	}

	printf("\n\nAES-256 CFB128 Encrypted:");
	for (int i = 0; i < text_size; i++)
	{
		if (i % 4 == 0) printf("\n");
		if (i % 16 == 0) printf("\n");
		printf("%02x ", ciphertext2[i]);
	}

	uint8_t *deciphertext2 = AES_CFB128_decrypt(ciphertext2, key256, iv, text_size, AES_256_KEY_SIZE_BYTES);
	if (!deciphertext2)
	{
		printf("AES-256 CFB128 decryption failed\n");
		free(ciphertext2);
		return 1;
	}

	printf("\n\nAES-256 CFB128 Decrypted:");
	for (int i = 0; i < text_size; i++)
	{
		if (i % 4 == 0) printf("\n");
		if (i % 16 == 0) printf("\n");
		printf("%02x ", deciphertext2[i]);
	}

	printf("\n");

	free(deciphertext2);
	free(ciphertext2);

	return 0;
}