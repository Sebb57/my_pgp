#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# RSA.py
#

from .Algo import Algo
from math import gcd


class RSA(Algo):
    def mod_inverse(self, e: int, mod: int) -> int:
        old_r, r = e, mod
        old_s, s = 1, 0

        while r != 0:
            quotient = old_r // r

            old_r, r = r, old_r - quotient * r
            old_s, s = s, old_s - quotient * s

        if old_r != 1:
            return -1

        return old_s % mod

    def get_size(self, n: int) -> int:
        return (n.bit_length() + 7) // 8

    def power(self, base: int, expo: int, m: int) -> int:
        res = 1
        base = base % m
        while expo > 0:
            if expo & 1:
                res = (res * base) % m
            base = (base * base) % m
            expo = expo // 2
        return res

    def generate_keys(self, pStr: str, qStr: str) -> tuple[str, str]:
        p_int = self.parse_key(pStr)
        q_int = self.parse_key(qStr)
        n = p_int * q_int

        fermat_primes = [65537, 257, 17, 5, 3]
        e = 0
        lambda_n = (p_int - 1) * (q_int - 1) // gcd(p_int - 1, q_int - 1)
        for candidate in fermat_primes:
            if candidate < lambda_n and gcd(candidate, lambda_n) == 1:
                e = candidate
                break
        d = self.mod_inverse(e, lambda_n)

        pub_key = e.to_bytes(self.get_size(n), byteorder="little").hex()
        priv_key = d.to_bytes(self.get_size(n), byteorder="little").hex()
        n_key = n.to_bytes(self.get_size(n), byteorder="little").hex()
        return (f"{pub_key}-{n_key}", f"{priv_key}-{n_key}")

    def encrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        e = self.parse_key(key.split(("-"))[0])
        n = self.parse_key(key.split(("-"))[1])
        key_size = len(bytes.fromhex(key.split(("-"))[0]))
        data = input.encode()
        result = bytearray()

        if block_mode:
            if len(data) != key_size:
                raise ValueError("message and key must be the same size in block mode")
            block_int = int.from_bytes(data, byteorder="little")
            cipher_int = self.power(block_int, e, n)
            result.extend(cipher_int.to_bytes(key_size, byteorder="little"))
            return result.hex()

        for i in range(0, len(data), key_size):
            block = data[i:i + key_size]
            if len(block) < key_size:
                block += b"\x00" * (key_size - len(block))
            block_int = int.from_bytes(block, byteorder="little")
            cipher_int = self.power(block_int, e, n)
            result.extend(cipher_int.to_bytes(key_size, byteorder="little"))
        return result.hex()

    def decrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        d = self.parse_key(key.split(("-"))[0])
        n = self.parse_key(key.split(("-"))[1])
        key_size = len(bytes.fromhex(key.split(("-"))[0]))
        data = bytes.fromhex(input.rstrip("\r\n"))
        result = bytearray()

        if block_mode:
            if len(data) != key_size:
                raise ValueError("Error: ciphered message and key must be the same size in block mode")
            block_int = int.from_bytes(data, byteorder="little")
            plain_int = self.power(block_int, d, n)
            result.extend(plain_int.to_bytes(key_size, byteorder="little"))
            return bytes(result).decode()

        for i in range(0, len(data), key_size):
            block = data[i:i + key_size]
            block_int = int.from_bytes(block, byteorder="little")
            plain_int = self.power(block_int, d, n)
            result.extend(plain_int.to_bytes(len(block), byteorder="little"))
        return bytes(result).rstrip(b"\x00").decode()
