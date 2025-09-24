// testing AES core key expansion module
// Reference keys is taken from "AES FIPS-197"
#include <stdio.h>
#include <stdlib.h>
#include "../../include/AES_core.h"
#include "../../include/AES_constants.h"

int main()
{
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

    uint32_t *words128 = key_expansion(key128, AES_128_KEY_SIZE_BITS);
    if (!words128)
    {
    	printf("128-bit key expansion failed\n");
    	return 1;
    }

    printf("Key 128 expanded:\n");
    for (int i = 0; i < (AES_128_ROUNDS + 1) * 4; i++)
    	printf("%08x\n", words128[i]);

    free(words128);

    uint32_t *words192 = key_expansion(key192, AES_192_KEY_SIZE_BITS);
    if (!words192)
    {
    	printf("192-bit key expansion failed\n");
    	return 1;
    }

    printf("\nKey 192 expanded:\n");
    for (int i = 0; i < (AES_192_ROUNDS + 1) * 4; i++)
    	printf("%08x\n", words192[i]);

    free(words192);

    uint32_t *words256 = key_expansion(key256, AES_256_KEY_SIZE_BITS);
    if (!words256)
    {
    	printf("256-bit key expansion failed\n");
    	return 1;
    }

    printf("\nKey 256 expanded:\n");
    for (int i = 0; i < (AES_256_ROUNDS + 1) * 4; i++)
    	printf("%08x\n", words256[i]);

    printf("\n");

    free(words256);

	return 0;
}