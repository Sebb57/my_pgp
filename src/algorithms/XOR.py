#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# XOR.py
#

from re import match

from .Algo import Algo


class XOR(Algo):
    def validate_key(self, key: str) -> None:
        try:
            if not match(r"^[0-9a-fA-F]+$", key):
                raise ValueError("Invalid key")
            key_int = self.parse_key(key)
            key_size = len(bytes.fromhex(key))
        except:
            raise ValueError("Invalid key")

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
