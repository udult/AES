// AES_core.c - AES algorithm core implementation source file
#include <stdlib.h>
#include "../include/AES_core.h"
#include "../include/AES_constants.h"

/*****************************************************************
 *                     CONSTANTS DECLARATION                     *
 *****************************************************************/

static const uint8_t sbox[256] = { 
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static const uint8_t inv_sbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

static const uint8_t mix_matrix[16] = {
	0x02, 0x03, 0x01, 0x01,
	0x01, 0x02, 0x03, 0x01,
	0x01, 0x01, 0x02, 0x03,
	0x03, 0x01, 0x01, 0x02
};

static const uint8_t inv_mix_matrix[16] = {
	0x0e, 0x0b, 0x0d, 0x09,
	0x09, 0x0e, 0x0b, 0x0d,
	0x0d, 0x09, 0x0e, 0x0b,
	0x0b, 0x0d, 0x09, 0x0e
};

static const uint32_t rcon[10] = { 
	0x01000000, 0x02000000, 
	0x04000000, 0x08000000,
	0x10000000, 0x20000000, 
	0x40000000, 0x80000000, 
	0x1b000000, 0x36000000
};

/**************************************************
 *                COMMON FUNCTIONS                *
 **************************************************/

static uint8_t gmul(uint8_t a, uint8_t b)
{
	uint8_t hbit;
	uint8_t r = 0;
	for (int i = 0; i < 8; i++)
	{
		if (b & 1) r ^= a;
		hbit = a & 0x80;
		a <<= 1;
		if (hbit) a ^= 0x1b;
		b >>= 1;
	}
	
	return r;
}

static void add_round_key(uint8_t *state, uint32_t *words)
{
	for (int i = 0; i < AES_BLOCK_ROWS; i++)
	{
		state[i * AES_BLOCK_COLS + 0] ^= words[0] >> (24 - i * 8) & 0xff;
		state[i * AES_BLOCK_COLS + 1] ^= words[1] >> (24 - i * 8) & 0xff;
		state[i * AES_BLOCK_COLS + 2] ^= words[2] >> (24 - i * 8) & 0xff;
		state[i * AES_BLOCK_COLS + 3] ^= words[3] >> (24 - i * 8) & 0xff;
	}
}

/***********************************************************************
 *                       ENCRYPTION BLOCK MODULE                       *
 ***********************************************************************/

static void sub_bytes(uint8_t *state)
{
	for (int i = 0; i < AES_BLOCK_SIZE; i++)
		state[i] = sbox[state[i] & 0xff];	
}

static void shift_rows(uint8_t *state)
{
	uint8_t temp[AES_BLOCK_SIZE];
	
	for (int i = 0; i < AES_BLOCK_SIZE; i++)
		temp[i] = state[i];
	
	for (int i = 0; i < AES_BLOCK_ROWS; i++) 
	{
		state[i * AES_BLOCK_COLS + 0] = temp[i * AES_BLOCK_COLS + (0 + i) % AES_BLOCK_COLS];
		state[i * AES_BLOCK_COLS + 1] = temp[i * AES_BLOCK_COLS + (1 + i) % AES_BLOCK_COLS];
		state[i * AES_BLOCK_COLS + 2] = temp[i * AES_BLOCK_COLS + (2 + i) % AES_BLOCK_COLS];
		state[i * AES_BLOCK_COLS + 3] = temp[i * AES_BLOCK_COLS + (3 + i) % AES_BLOCK_COLS];
	}
}

static void mix_columns(uint8_t *state)
{
	uint8_t temp[AES_BLOCK_ROWS];
	
	for (int i = 0; i < AES_BLOCK_COLS; i++)
	{
		for (int j = 0; j < AES_BLOCK_ROWS; j++)
			temp[j] = state[j * AES_BLOCK_COLS + i];
		
		for (int j = 0; j < AES_BLOCK_ROWS; j++)
			state[j * AES_BLOCK_COLS + i] = 
			gmul(temp[0], mix_matrix[j * 4 + 0])^
			gmul(temp[1], mix_matrix[j * 4 + 1])^
			gmul(temp[2], mix_matrix[j * 4 + 2])^
			gmul(temp[3], mix_matrix[j * 4 + 3]);	
	}
}

uint8_t *encrypt_block(uint8_t *in, int Nr, uint32_t *words)
{
	uint8_t	*out = (uint8_t*) calloc(AES_BLOCK_SIZE, sizeof(uint8_t));
	
	if (!out) 
		return NULL;
	
	uint8_t state[AES_BLOCK_SIZE];
	for (int i = 0; i < AES_BLOCK_COLS; i++)
	{
		state[i * AES_BLOCK_ROWS + 0] = in[0 * AES_BLOCK_COLS + i];
		state[i * AES_BLOCK_ROWS + 1] = in[1 * AES_BLOCK_COLS + i];
		state[i * AES_BLOCK_ROWS + 2] = in[2 * AES_BLOCK_COLS + i];
		state[i * AES_BLOCK_ROWS + 3] = in[3 * AES_BLOCK_COLS + i];
	}
	
	add_round_key(state, words);
	
	for (int i = 1; i < Nr; i++)
	{
		sub_bytes(state);
		shift_rows(state);
		mix_columns(state);
		add_round_key(state, words + i * AES_BLOCK_ROWS);
	}
	
	sub_bytes(state);
	shift_rows(state);
	add_round_key(state, words + Nr * AES_BLOCK_ROWS);

	for (int i = 0; i < AES_BLOCK_ROWS; i++)
	{
		out[i * AES_BLOCK_COLS + 0] = state[0 * AES_BLOCK_ROWS + i];
		out[i * AES_BLOCK_COLS + 1] = state[1 * AES_BLOCK_ROWS + i];
		out[i * AES_BLOCK_COLS + 2] = state[2 * AES_BLOCK_ROWS + i];
		out[i * AES_BLOCK_COLS + 3] = state[3 * AES_BLOCK_ROWS + i];
	}
	
	return out;
}

/***********************************************************************
 *                       DECRYPTION BLOCK MODULE                       *
 ***********************************************************************/

static int mod(int num, int mod)
{
	int result = num % mod;
	if (result < 0)
		result += mod;
	return result;
}

static void inv_sub_bytes(uint8_t *state)
{
	for (int i = 0; i < AES_BLOCK_SIZE; i++)
		state[i] = inv_sbox[state[i] & 0xff];
}

static void inv_shift_rows(uint8_t *state)
{
	uint8_t temp[AES_BLOCK_SIZE];

	for (int i = 0; i < AES_BLOCK_SIZE; i++)
		temp[i] = state[i];

	for (int i = 0; i < AES_BLOCK_ROWS; i++)
	{
		state[i * AES_BLOCK_COLS + 0] = temp[i * AES_BLOCK_COLS + mod(0 - i, AES_BLOCK_COLS)];
		state[i * AES_BLOCK_COLS + 1] = temp[i * AES_BLOCK_COLS + mod(1 - i, AES_BLOCK_COLS)];
		state[i * AES_BLOCK_COLS + 2] = temp[i * AES_BLOCK_COLS + mod(2 - i, AES_BLOCK_COLS)];
		state[i * AES_BLOCK_COLS + 3] = temp[i * AES_BLOCK_COLS + mod(3 - i, AES_BLOCK_COLS)];
	}
}

static void inv_mix_columns(uint8_t *state)
{
	uint8_t temp[AES_BLOCK_ROWS];
	
	for (int i = 0; i < AES_BLOCK_COLS; i++)
	{
		for (int j = 0; j < AES_BLOCK_ROWS; j++)
			temp[j] = state[j * AES_BLOCK_COLS + i];
		
		for (int j = 0; j < AES_BLOCK_ROWS; j++)
			state[j * AES_BLOCK_COLS + i] = 
			gmul(temp[0], inv_mix_matrix[j * 4 + 0])^
			gmul(temp[1], inv_mix_matrix[j * 4 + 1])^
			gmul(temp[2], inv_mix_matrix[j * 4 + 2])^
			gmul(temp[3], inv_mix_matrix[j * 4 + 3]);	
	}
}

uint8_t *decrypt_block(uint8_t *in, int Nr, uint32_t *words)
{
	uint8_t *out = (uint8_t*) calloc(AES_BLOCK_SIZE, sizeof(uint8_t));

	if (!out)
		return NULL;

	uint8_t state[AES_BLOCK_SIZE];
	for (int i = 0; i < AES_BLOCK_COLS; i++)
	{
		state[i * AES_BLOCK_ROWS + 0] = in[0 * AES_BLOCK_COLS + i];
		state[i * AES_BLOCK_ROWS + 1] = in[1 * AES_BLOCK_COLS + i];
		state[i * AES_BLOCK_ROWS + 2] = in[2 * AES_BLOCK_COLS + i];
		state[i * AES_BLOCK_ROWS + 3] = in[3 * AES_BLOCK_COLS + i];
	}

	add_round_key(state, words + Nr * AES_BLOCK_ROWS);

	for (int i = Nr - 1; i > 0; i--)
	{
		inv_shift_rows(state);
		inv_sub_bytes(state);
		add_round_key(state, words + i * AES_BLOCK_ROWS);
		inv_mix_columns(state);
	}

	inv_shift_rows(state);
	inv_sub_bytes(state);
	add_round_key(state, words);

	for (int i = 0; i < AES_BLOCK_ROWS; i++)
	{
		out[i * AES_BLOCK_COLS + 0] = state[0 * AES_BLOCK_ROWS + i];
		out[i * AES_BLOCK_COLS + 1] = state[1 * AES_BLOCK_ROWS + i];
		out[i * AES_BLOCK_COLS + 2] = state[2 * AES_BLOCK_ROWS + i];
		out[i * AES_BLOCK_COLS + 3] = state[3 * AES_BLOCK_ROWS + i];
	}

	return out;
}

/**************************************************************
 *                    KEY EXPANSION MODULE                    *
 **************************************************************/

static uint32_t rot_word(uint32_t word) { return (word << 8) | (word >> 24); }

static uint32_t sub_word(uint32_t word)
{
	return	(sbox[word >> 24 & 0xff] << 24) | (sbox[word >> 16 & 0xff] << 16) | 
			(sbox[word >>  8 & 0xff] <<  8) | (sbox[word & 0xff]); 
}

uint32_t *key_expansion(uint8_t *key, size_t key_size_bits)
{
	int Nk;
	int Nr;

	switch (key_size_bits)
	{
		case AES_128_KEY_SIZE_BITS: Nk = 4; Nr = AES_128_ROUNDS; break;
		case AES_192_KEY_SIZE_BITS: Nk = 6; Nr = AES_192_ROUNDS; break;
		case AES_256_KEY_SIZE_BITS: Nk = 8; Nr = AES_256_ROUNDS; break;
		default: return NULL;
	}

	size_t words_size = (Nr + 1) * AES_BLOCK_ROWS;
	uint32_t *words = (uint32_t*) calloc(words_size, sizeof(uint32_t));

	if (!words)
		return NULL;

	for (int i = 0; i < Nk; i++)
	{
		words[i] = 
		(key[i * AES_BLOCK_COLS + 0] << 24) | 
		(key[i * AES_BLOCK_COLS + 1] << 16) | 
		(key[i * AES_BLOCK_COLS + 2] <<  8) | 
		(key[i * AES_BLOCK_COLS + 3]);
	}

	uint32_t temp;
	for (int i = Nk; i < words_size; i++)
	{
		temp = words[i - 1];
		
		if (i % Nk == 0)
			temp = sub_word(rot_word(temp)) ^ rcon[i / Nk - 1];
		
		else if (Nk > 6 && i % Nk == 4)
			temp = sub_word(temp);
			
		words[i] = temp ^ words[i - Nk];
	}

	return words;
}

/* END OF THE AES CORE DEFENITION */