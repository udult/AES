// testing AES core encrypt module
// Reference data is taken from "AES FIPS-197"
#include <stdio.h>
#include <stdlib.h>
#include "../../include/AES_core.h"
#include "../../include/AES_constants.h"

int main()
{
	uint8_t key[] = {
		0x2b, 0x7e, 0x15, 0x16, 
		0x28, 0xae, 0xd2, 0xa6, 
		0xab, 0xf7, 0x15, 0x88, 
		0x09, 0xcf, 0x4f, 0x3c
	};

	uint8_t input[] = {
		0x32, 0x43, 0xf6, 0xa8, 
		0x88, 0x5a, 0x30, 0x8d, 
		0x31, 0x31, 0x98, 0xa2, 
		0xe0, 0x37, 0x07, 0x34
	};

	printf("Input data:");
	for (int i = 0; i < AES_BLOCK_SIZE; i++)
	{
		if (i % 4 == 0) printf("\n");
		printf("%02x ", input[i]);
	}

	uint32_t *words = key_expansion(key, AES_128_KEY_SIZE_BITS);
	if (!words)
	{
		printf("key expansion failed\n");
		return 1;
	}

	uint8_t *ciphertext = encrypt_block(input, AES_128_ROUNDS, words);
	if (!ciphertext)
	{
		printf("block encryption failed\n");
		free(words);
		return 1;
	}

	printf("\nEncrypted data:");
	for (int i = 0; i < AES_BLOCK_SIZE; i++)
	{
		if (i % 4 == 0) printf("\n");
		printf("%02x ", ciphertext[i]);
	}

	printf("\n");

	free(ciphertext);
	free(words);

	return 0;
}