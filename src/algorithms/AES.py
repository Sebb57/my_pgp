#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# XOR.py
#

from typing import List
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

def _left_circular_bitshift(nb: int, d: int, N: int):
    return ((nb << d) % (1 << 32)) | (nb >> (N-d))

def _right_circular_bitshift(nb: int, d: int, N: int):
    return (nb >> d) | ((nb << (N-d)) % (1 << 32))

class AES(Algo):
    def _get_rcon(i: int):
        if i < 1 or i > 10:
            raise ValueError("rcon's index must be between 1 and 10 included.")
        rci = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36][i-1]
        return rci << 24

    def _S_Box(self, b: int) -> int:
        return _AES_SBOX[b]

    def _SubWorld(self, word: int):
        return sum([self._S_Box((word >> (i*8)) & 256) << (i*8) for i in range(4)])

    def _RotWorld(self, word: int) -> int:
        return _right_circular_bitshift(word, 8, 32)

    def _get_origin_words(key: int, N: int) -> List[int]:
        return [(key >> (i*32)) % (1 << 32) for i in range(N)][::-1]

    def _key_expansion(self, key: int, R: int, N: int):
        """
        Key expansion creates round keys used in the AES.

        :param key: Key used to encrypt date
        :type key: str
        :param R: number of round keys needed. 11 for AES-128, 13 for AES-192, 15 for AES-256.
        :type R: int
        :param N: number of words. 4 for AES-128, 6 for AES-192, 8 for AES-256.
        :type N: int
        """
        origin_words = self._get_origin_words(key, N)
        words = list(origin_words)
        for i in range(N, 4 * R):
            new_word = 0
            if i >= N and i % N == 0:
                new_word = words[i-N] ^ self._SubWorld(self._RotWorld(words[i-1])) ^ self._get_rcon(i/N)
            elif i >= N and N > 6 and i % N == 4:
                new_word = words[i-N] ^ self._SubWorld(words[i-1])
            else:
                new_word = words[i-N] ^ words[i-1]
            words.append(new_word)

        round_keys = [words[i] << 24 + words[i+1] << 16 + words[i+2] << 8 + words[i+3] for i in range(0, 4*R, 4)]
        return round_keys


    def encrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        key_int = self.parse_key(key)
        key_size = len(bytes.fromhex(key))
        data = input.encode()
        result = bytearray()

        if block_mode:
            if len(data) != key_size:
                raise ValueError("message and key must be the same size in block mode")
            block_int = int.from_bytes(data, byteorder="big")
            cipher_int = block_int ^ key_int
            result.extend(cipher_int.to_bytes(key_size, byteorder="little"))
            return result.hex()

        for i in range(0, len(data), key_size):
            block = data[i:i + key_size]
            if len(block) < key_size:
                block += b"\x00" * (key_size - len(block))
            block_int = int.from_bytes(block, byteorder="big")
            cipher_int = block_int ^ key_int
            result.extend(cipher_int.to_bytes(key_size, byteorder="little"))
        return result.hex()

    def decrypt(self, input: str, key: str, block_mode: bool = False) -> str:
            key_int = self.parse_key(key)
            key_size = len(bytes.fromhex(key))
            data = bytes.fromhex(input.rstrip("\r\n"))
            result = bytearray()

            if block_mode:
                if len(data) != key_size:
                    raise ValueError("Error: ciphered message and key must be the same size in block mode")
                block_int = int.from_bytes(data, byteorder="little")
                plain_int = block_int ^ key_int
                result.extend(plain_int.to_bytes(key_size, byteorder="big"))
                return bytes(result).decode()

            for i in range(0, len(data), key_size):
                block = data[i:i + key_size]
                block_int = int.from_bytes(block, byteorder="little")
                plain_int = block_int ^ key_int
                result.extend(plain_int.to_bytes(len(block), byteorder="big"))
            return bytes(result).rstrip(b"\x00").decode()
