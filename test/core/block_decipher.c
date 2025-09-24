// testing AES core decrypt module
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
		0x39, 0x25, 0x84, 0x1d,
		0x02, 0xdc, 0x09, 0xfb,
		0xdc, 0x11, 0x85, 0x97,
		0x19, 0x6a, 0x0b, 0x32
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
		printf("Key expansion failed\n");
		return 1;
	}

	uint8_t *plaintext = decrypt_block(input, AES_128_ROUNDS, words);
	if (!plaintext)
	{
		printf("block encryption failed\n");
		free(words);
		return 1;
	}

	printf("\nDecrypted data:");
	for (int i = 0; i < AES_BLOCK_SIZE; i++)
	{
		if (i % 4 == 0) printf("\n");
		printf("%02x ", plaintext[i]);
	}

	printf("\n");

	free(plaintext);
	free(words);

	return 0;
}