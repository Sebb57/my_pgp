#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# XOR.py
#

from re import match

from .Algo import Algo

_AES_SBOX = [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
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
                0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16]

_AES_INV_SBOX = [0] * 256

for i, value in enumerate(_AES_SBOX):
    _AES_INV_SBOX[value] = i

BLOCK_SIZE = 16

_RCI = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]

def _left_circular_bitshift(nb: bytearray) -> bytearray:
    return nb[1:] + nb[:1]

def _right_circular_bitshift(nb: bytearray) -> bytearray:
    return nb[-1:] + nb[:-1]

def _xor_bytearrays(a: bytearray, b: bytearray) -> bytearray:
    return bytearray(x^y for x, y in zip(a, b, strict=False))

class AES(Algo):
    def _get_rcon(self, i: int):
        if i < 1 or i > 10:
            raise ValueError("rcon's index must be between 1 and 10 included.")
        return bytearray([_RCI[i-1], 0, 0, 0])

    def _S_Box(self, b: int) -> int:
        return _AES_SBOX[b]

    def _SubWord(self, word: bytearray):
        return bytearray(self._S_Box(b) for b in word)

    def _RotWord(self, word: bytearray) -> bytearray:
        return _left_circular_bitshift(word)

    def _get_origin_words(self, key: bytearray, N: int) -> list[bytearray]:
        return [bytearray(key[i:i+4][::-1]) for i in range(0, 4 * N, 4)]

    def _key_expansion(self, key: bytearray, R: int, N: int):
        """
        Key expansion creates round keys used in the AES.

        :param key: Key used to encrypt date
        :type key: bytearray
        :param R: number of round keys needed. 11 for AES-128, 13 for AES-192, 15 for AES-256.
        :type R: int
        :param N: number of words. 4 for AES-128, 6 for AES-192, 8 for AES-256.
        :type N: int
        """
        words: list[bytearray] = self._get_origin_words(key, N)
        for i in range(N, 4 * R):
            if i % N == 0:
                new_word = _xor_bytearrays(_xor_bytearrays(words[i-N], self._SubWord(self._RotWord(words[i-1]))), self._get_rcon(i//N))
            elif N > 6 and i % N == 4:
                new_word = _xor_bytearrays(words[i-N], self._SubWord(words[i-1]))
            else:
                new_word = _xor_bytearrays(words[i-N], words[i-1])
            words.append(new_word)

        round_keys = [bytearray().join(words[i:i+4]) for i in range(0, 4 * R, 4)]
        return round_keys

    def _add_round_key(self, state: bytearray, round_key: bytearray) -> bytearray:
        return _xor_bytearrays(state, round_key)

    def _sub_bytes(self, state: bytearray) -> bytearray:
        return bytearray(self._S_Box(b) for b in state)

    def _shift_rows(self, state: bytearray) -> bytearray:
        return bytearray([
            state[0], state[5], state[10], state[15],
            state[4], state[9], state[14], state[3],
            state[8], state[13], state[2], state[7],
            state[12], state[1], state[6], state[11]
        ])

    def _mix_mul(self, b: int) -> int:
        b <<= 1
        if b & 0x100:
            b ^= 0x1b

        return b & 0xff

    def _mix_columns(self, state: bytearray) -> bytearray:
        res = bytearray(16)

        for i in range(0, 4):
            a = state[i*4]
            b = state[i*4 + 1]
            c = state[i*4 + 2]
            d = state[i*4 + 3]

            res[i*4] = self._mix_mul(a) ^ (self._mix_mul(b) ^ b) ^ c ^ d
            res[i*4 + 1] = a ^ self._mix_mul(b) ^ (self._mix_mul(c) ^ c) ^ d
            res[i*4 + 2] = a ^ b ^ self._mix_mul(c) ^ (self._mix_mul(d) ^ d)
            res[i*4 + 3] = (self._mix_mul(a) ^ a) ^ b ^ c ^ self._mix_mul(d)

        return res

    def validate_key(self, key: str) -> None:
        result = match(r"^[0-9a-fA-F]+$", key)
        key_bytes = bytes.fromhex(key)
        key_size = len(bytes.fromhex(key)) * 8

        if not result or key_size not in (128, 192, 156):
            raise ValueError("Key must be of length: 128, 192 or 256.")

    def encrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        key_bytes = bytes.fromhex(key)
        key_size = len(bytes.fromhex(key)) * 8

        match key_size:
            case 128:
                R = 11
                N = 4
            case 192:
                R = 13
                N = 6
            case 256:
                R = 15
                N = 8
            case _:
                raise ValueError("Key must be of length: 128, 192 or 256.")

        round_keys = self._key_expansion(key_bytes, R, N)

        data = input.encode()
        result = bytearray()

        if block_mode and len(key_bytes) != len(data):
            raise ValueError("message and key must be the same size in block mode")

        for i in range(0, len(data), BLOCK_SIZE):
            block = data[i:i + BLOCK_SIZE]

            if len(block) < BLOCK_SIZE:
                block += b"\x00" * (BLOCK_SIZE - len(block))

            state = bytearray(block)

            # Step 2
            state = self._add_round_key(state, round_keys[0])

            # Step 3
            for round in range(1, R - 1):
                state = self._sub_bytes(state)
                state = self._shift_rows(state)
                state = self._mix_columns(state)
                state = self._add_round_key(state, round_keys[round])

            # Step 4
            state = self._sub_bytes(state)
            state = self._shift_rows(state)
            state = self._add_round_key(state, round_keys[R - 1])

            result.extend(state)

        result = b"".join(self._get_origin_words(result, N))
        return result.hex()


    def _inv_sub_bytes(self, state: bytearray) -> bytearray:
        return bytearray(_AES_INV_SBOX[b] for b in state)

    def _inv_shift_rows(self, state: bytearray) -> bytearray:
        return bytearray([
            state[0], state[13], state[10], state[7],
            state[4], state[1], state[14], state[11],
            state[8], state[5], state[2], state[15],
            state[12], state[9], state[6], state[3]
        ])

    def _inv_mix_mul(self, a: int, b: int) -> int:
        result = 0
        while b:
            if b & 1:
                result ^= a
            a = self._mix_mul(a)
            b >>= 1

        return result

    def _inv_mix_columns(self, state: bytearray) -> bytearray:
        res = bytearray(16)

        for i in range(0, 16, 4):
            a, b, c, d = state[i:i + 4]

            res[i] = self._inv_mix_mul(a, 0x0e) ^ self._inv_mix_mul(b, 0x0b) ^ self._inv_mix_mul(c, 0x0d) ^ self._inv_mix_mul(d, 0x09)
            res[i + 1] = self._inv_mix_mul(a, 0x09) ^ self._inv_mix_mul(b, 0x0e) ^ self._inv_mix_mul(c, 0x0b) ^ self._inv_mix_mul(d, 0x0d)
            res[i + 2] = self._inv_mix_mul(a, 0x0d) ^ self._inv_mix_mul(b, 0x09) ^ self._inv_mix_mul(c, 0x0e) ^ self._inv_mix_mul(d, 0x0b)
            res[i + 3] = self._inv_mix_mul(a, 0x0b) ^ self._inv_mix_mul(b, 0x0d) ^ self._inv_mix_mul(c, 0x09) ^ self._inv_mix_mul(d, 0x0e)

        return res

    def decrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        key_bytes = bytes.fromhex(key)
        key_size = len(bytes.fromhex(key)) * 8

        match key_size:
            case 128:
                R = 11
                N = 4
            case 192:
                R = 13
                N = 6
            case 256:
                R = 15
                N = 8
            case _:
                raise ValueError("Key must be of length: 128, 192 or 256.")

        round_keys = self._key_expansion(key_bytes, R, N)

        data = bytes.fromhex(input.rstrip("\r\n"))
        data = b"".join(data[i:i + 4][::-1] for i in range(0, len(data), 4))
        result = bytearray()

        if len(data) % BLOCK_SIZE != 0:
            raise ValueError("Message length must be a multiple of 16 bytes.")

        for i in range(0, len(data), BLOCK_SIZE):
            state = bytearray(data[i:i + BLOCK_SIZE])

            # Step 2
            state = self._add_round_key(state, round_keys[R - 1])

            # Step 3
            for round in range(R - 2, 0, -1):
                state = self._inv_shift_rows(state)
                state = self._inv_sub_bytes(state)
                state = self._add_round_key(state, round_keys[round])
                state = self._inv_mix_columns(state)

            # Step 4
            state = self._inv_shift_rows(state)
            state = self._inv_sub_bytes(state)
            state = self._add_round_key(state, round_keys[0])

            result.extend(state)

        return bytes(result).rstrip(b"\x00").decode()
