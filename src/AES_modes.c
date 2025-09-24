// AES_modes.c - AES algorithm modes implementation source file
#include <stdlib.h>
#include "../include/AES_core.h"
#include "../include/AES_modes.h"
#include "../include/AES_constants.h"

/********************
 *      COMMON      *
 ********************/

static int key_validate(int key_size)
{
	switch (key_size)
	{
		case AES_128_KEY_SIZE_BYTES: return AES_128_ROUNDS;	
		case AES_192_KEY_SIZE_BYTES: return AES_192_ROUNDS;
		case AES_256_KEY_SIZE_BYTES: return AES_256_ROUNDS;
		default: return 0;
	}
}

static void block_xor(uint8_t *state, uint8_t *block)
{
	for (int i = 0; i < AES_BLOCK_SIZE; i++)
		state[i] ^= block[i];
}

/**************************************************************
 *                    ELECTRONIC CODE BOOK                    *
 **************************************************************/

uint8_t *AES_ECB_encrypt(uint8_t *plaintext, uint8_t *key, size_t text_size, size_t key_size)
{
	int Nr = key_validate(key_size);
	if (!Nr)
		return NULL;

	uint32_t *words = key_expansion(key, key_size * 8);
	if (!words)
		return NULL;

	uint8_t *ciphertext = (uint8_t*) calloc(text_size, sizeof(uint8_t));
	if (!ciphertext)
	{
		free(words);
		return NULL;
	} 

	/*================================================================*/

	uint8_t *temp;
	for (int i = 0; i < text_size / AES_BLOCK_SIZE; i++)
	{
		temp = encrypt_block(plaintext + i * AES_BLOCK_SIZE, Nr, words);
		if (!temp)
		{
			free(ciphertext);
			free(words);
			return NULL;
		}

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			ciphertext[i * AES_BLOCK_SIZE + j] = temp[j];

		free(temp);
	}

	free(words);
	return ciphertext;
}

uint8_t *AES_ECB_decrypt(uint8_t *ciphertext, uint8_t *key, size_t text_size, size_t key_size)
{
	int Nr = key_validate(key_size);
	if (!Nr)
		return NULL;

	uint32_t *words = key_expansion(key, key_size * 8);
	if (!words)
		return NULL;

	uint8_t *plaintext = (uint8_t*) calloc(text_size, sizeof(uint8_t));
	if (!plaintext)
	{
		free(words);
		return NULL;
	}

	/*================================================================*/

	uint8_t *temp;
	for (int i = 0; i < text_size / AES_BLOCK_SIZE; i++)
	{
		temp = decrypt_block(ciphertext + i * AES_BLOCK_SIZE, Nr, words);
		if (!temp)
		{
			free(plaintext);
			free(words);
			return NULL;
		}

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			plaintext[i * AES_BLOCK_SIZE + j] = temp[j];

		free(temp);
	}

	free(words);
	return plaintext;
}

/*****************************************************************
 *                     CIPHER BLOCK CHAINING                     *
 *****************************************************************/

uint8_t *AES_CBC_encrypt(uint8_t *plaintext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size)
{
	int Nr = key_validate(key_size);
	if (!Nr)
		return NULL;

	uint32_t *words = key_expansion(key, key_size * 8);
	if (!words)
		return NULL;

	uint8_t *ciphertext = (uint8_t*) calloc(text_size, sizeof(uint8_t));
	if (!ciphertext)
	{
		free(words);
		return NULL;
	}

	/*================================================================*/

	uint8_t *temp;
	uint8_t block[AES_BLOCK_SIZE];

	for (int i = 0; i < AES_BLOCK_SIZE; i++)
		block[i] = iv[i];

	for (int i = 0; i < text_size / AES_BLOCK_SIZE; i++)
	{
		block_xor(block, plaintext + i * AES_BLOCK_SIZE);

		temp = encrypt_block(block, Nr, words);
		if (!temp)
		{
			free(ciphertext);
			free(words);
			return NULL;
		}

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			ciphertext[i * AES_BLOCK_SIZE + j] = temp[j];

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			block[j] = temp[j];

		free(temp);
	}

	free(words);
	return ciphertext;
}

uint8_t *AES_CBC_decrypt(uint8_t *ciphertext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size)
{
	int Nr = key_validate(key_size);
	if (!Nr)
		return NULL;

	uint32_t *words = key_expansion(key, key_size * 8);
	if (!words)
		return NULL;

	uint8_t *plaintext = (uint8_t*) calloc(text_size, sizeof(uint8_t));
	if (!plaintext)
	{
		free(words);
		return NULL;
	}

	/*================================================================*/

	uint8_t *temp;
	uint8_t block[AES_BLOCK_SIZE];

	for (int i = 0; i < AES_BLOCK_SIZE; i++)
		block[i] = iv[i];

	for (int i = 0; i < text_size / AES_BLOCK_SIZE; i++)
	{
		temp = decrypt_block(ciphertext + i * AES_BLOCK_SIZE, Nr, words);
		if (!temp)
		{
			free(plaintext);
			free(words);
			return NULL;
		}

		block_xor(temp, block);

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			plaintext[i * AES_BLOCK_SIZE + j] = temp[j];

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			block[j] = ciphertext[i * AES_BLOCK_SIZE + j];

		free(temp);
	}

	free(words);
	return plaintext;
}

/***********************************************************      
 *                   CIPHER FEEDBACK-128                   *
 ***********************************************************/

uint8_t *AES_CFB128_encrypt(uint8_t *plaintext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size)
{
	int Nr = key_validate(key_size);
	if (!Nr)
		return NULL;

	uint32_t *words = key_expansion(key, key_size * 8);
	if (!words)
		return NULL;

	uint8_t *ciphertext = (uint8_t*) calloc(text_size, sizeof(uint8_t));
	if (!ciphertext)
	{
		free(words);
		return NULL;
	}

	/*================================================================*/

	uint8_t *temp;
	uint8_t block[AES_BLOCK_SIZE];

	for (int i = 0; i < AES_BLOCK_SIZE; i++)
		block[i] = iv[i];

	for (int i = 0; i < text_size / AES_BLOCK_SIZE; i++)
	{
		temp = encrypt_block(block, Nr, words);
		if (!temp)
		{
			free(ciphertext);
			free(words);
			return NULL;
		}

		block_xor(temp, plaintext + i * AES_BLOCK_SIZE);

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			ciphertext[i * AES_BLOCK_SIZE + j] = temp[j];

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			block[j] = temp[j];

		free(temp);
	}

	free(words);
	return ciphertext;
}

uint8_t *AES_CFB128_decrypt(uint8_t *ciphertext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size)
{
	int Nr = key_validate(key_size);
	if (!Nr)
		return NULL;

	uint32_t *words = key_expansion(key, key_size * 8);
	if (!words)
		return NULL;

	uint8_t *plaintext = (uint8_t*) calloc(text_size, sizeof(uint8_t));
	if (!plaintext)
	{
		free(words);
		return NULL;
	}

	/*================================================================*/

	uint8_t *temp;
	uint8_t block[AES_BLOCK_SIZE];

	for (int i = 0; i < AES_BLOCK_SIZE; i++)
		block[i] = iv[i];

	for (int i = 0; i < text_size / AES_BLOCK_SIZE; i++)
	{
		temp = encrypt_block(block, Nr, words);
		if (!temp)
		{
			free(plaintext);
			free(words);
			return NULL;
		}

		block_xor(temp, ciphertext + i * AES_BLOCK_SIZE);

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			plaintext[i * AES_BLOCK_SIZE + j] = temp[j];

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			block[j] = ciphertext[i * AES_BLOCK_SIZE + j];

		free(temp);
	}

	free(words);
	return plaintext;
}

/***********************************************
 *               OUTPUT FEEDBACK               *
 ***********************************************/

uint8_t *AES_OFB_encrypt(uint8_t *plaintext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size)
{
	int Nr = key_validate(key_size);
	if (!Nr)
		return NULL;

	uint32_t *words = key_expansion(key, key_size * 8);
	if (!words)
		return NULL;

	uint8_t *ciphertext = (uint8_t*) calloc(text_size, sizeof(uint8_t));
	if (!ciphertext)
	{
		free(words);
		return NULL;
	}

	/*================================================================*/

	uint8_t *temp;
	uint8_t block[AES_BLOCK_SIZE];

	for (int i = 0; i < AES_BLOCK_SIZE; i++)
		block[i] = iv[i];

	for (int i = 0; i < text_size / AES_BLOCK_SIZE; i++)
	{
		temp = encrypt_block(block, Nr, words);
		if (!temp)
		{
			free(ciphertext);
			free(words);
			return NULL;
		}

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			block[j] = temp[j];

		block_xor(temp, plaintext + i * AES_BLOCK_SIZE);

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			ciphertext[i * AES_BLOCK_SIZE + j] = temp[j];

		free(temp);
	}

	free(words);
	return ciphertext;
}

uint8_t *AES_OFB_decrypt(uint8_t *ciphertext, uint8_t *key, uint8_t *iv, size_t text_size, size_t key_size)
{
	int Nr = key_validate(key_size);
	if (!Nr)
		return NULL;

	uint32_t *words = key_expansion(key, key_size * 8);
	if (!words)
		return NULL;

	uint8_t *plaintext = (uint8_t*) calloc(text_size, sizeof(uint8_t));
	if (!plaintext)
	{
		free(words);
		return NULL;
	}

	/*================================================================*/

	uint8_t *temp;
	uint8_t block[AES_BLOCK_SIZE];

	for (int i = 0; i < AES_BLOCK_SIZE; i++)
		block[i] = iv[i];

	for (int i = 0; i < text_size / AES_BLOCK_SIZE; i++)
	{
		temp = encrypt_block(block, Nr, words);
		if (!temp)
		{
			free(plaintext);
			free(words);
			return NULL;
		}

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			block[j] = temp[j];

		block_xor(temp, ciphertext + i * AES_BLOCK_SIZE);

		for (int j = 0; j < AES_BLOCK_SIZE; j++)
			plaintext[i * AES_BLOCK_SIZE + j] = temp[j];

		free(temp);
	}

	free(words);
	return plaintext;
}

/* END OF THE AES MODES DEFENITION */