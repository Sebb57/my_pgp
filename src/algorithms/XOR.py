#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# XOR.py
#

from .Algo import Algo


class XOR(Algo):
<<<<<<< Updated upstream
    def encrypt(self, input: str, key: str) -> str:
        return f"xor encrypt: {input}, key: {key}"

    def decrypt(self, input: str, key: str) -> str:
        return f"xor decrypt: {input}, key: {key}"

=======
    def encrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        key_int = self.parse_key(key)
        key_size = len(bytes.fromhex(key))
        data = input.encode()
        result = bytearray()

        for i in range(0, len(data), key_size):
            block = data[i:i + key_size]
            if len(block) < key_size:
                block += b"\x00" * (key_size - len(block))
            block_int = int.from_bytes(block, byteorder="little")
            cipher_int = block_int ^ key_int
            result.extend(cipher_int.to_bytes(key_size, byteorder="little"))
            if block_mode:
                break
        return result.hex()

    def decrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        key_int = self.parse_key(key)
        key_size = len(bytes.fromhex(key))
        data = bytes.fromhex(input)
        result = bytearray()

        for i in range(0, len(data), key_size):
            block = data[i:i + key_size]
            block_int = int.from_bytes(block, byteorder="little")
            plain_int = block_int ^ key_int
            result.extend(plain_int.to_bytes(len(block), byteorder="little"))
            if block_mode:
                break
        return bytes(result).rstrip(b"\x00").decode()
>>>>>>> Stashed changes
