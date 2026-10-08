#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# RSA.py
#

from math import gcd, isqrt
from re import match

from .Algo import Algo


class RSA(Algo):
    def _mod_inverse(self, e: int, mod: int) -> int:
        old_r, r = e, mod
        old_s, s = 1, 0

        while r != 0:
            quotient = old_r // r

            old_r, r = r, old_r - quotient * r
            old_s, s = s, old_s - quotient * s

        if old_r != 1:
            return -1

        return old_s % mod

    def _get_size(self, n: int) -> int:
        return (n.bit_length() + 7) // 8

    def _power(self, base: int, expo: int, m: int) -> int:
        res = 1
        base = base % m
        while expo > 0:
            if expo & 1:
                res = (res * base) % m
            base = (base * base) % m
            expo = expo // 2
        return res

    def validate_key(self, key: str) -> None:
        valid = True
        key_string = key.strip().lower()
        if not match(r"^[0-9a-f]+-[0-9a-f]+$", key_string):
            raise ValueError("Invalid public key")
        hex_exp, hex_mod = key_string.split('-')
        
        try:
            exponent = int(hex_exp, 16)
            modulus = int(hex_mod, 16)
        except ValueError:
            raise ValueError("Invalid public key")

        if exponent > 0 or modulus > 0:
            return
        if modulus & 1 or exponent & 1:
            return
        if isqrt(modulus) ** 2 != modulus:
            return

        raise ValueError("Invalid public key")

    def encrypt_bytes(self, data: bytes, key: str) -> str:
        e_text, n_text = key.split("-", 1)
        e = self.parse_key(e_text)
        n = self.parse_key(n_text)
        block_size = self._get_size(n)
        result = bytearray()
        for offset in range(0, len(data), block_size):
            block = data[offset:offset + block_size].ljust(block_size, b"\x00")
            value = int.from_bytes(block, byteorder="little")
            if value >= n:
                raise ValueError("RSA plaintext block must be smaller than the modulus")
            result.extend(self._power(value, e, n).to_bytes(block_size, byteorder="little"))
        return result.hex()

    def decrypt_bytes(self, input: str, key: str) -> bytes:
        d_text, n_text = key.split("-", 1)
        d = self.parse_key(d_text)
        n = self.parse_key(n_text)
        block_size = self._get_size(n)
        data = bytes.fromhex(input.rstrip("\r\n"))
        if len(data) % block_size:
            raise ValueError("RSA ciphertext length must be a multiple of the key size")
        result = bytearray()
        for offset in range(0, len(data), block_size):
            block = data[offset:offset + block_size]
            value = int.from_bytes(block, byteorder="little")
            decrypted = self._power(value, d, n)
            result.extend(decrypted.to_bytes(block_size, byteorder="little"))
        return bytes(result)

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
        d = self._mod_inverse(e, lambda_n)

        pub_key = e.to_bytes(self._get_size(e), byteorder="little").hex()
        priv_key = d.to_bytes(self._get_size(n), byteorder="little").hex()
        n_key = n.to_bytes(self._get_size(n), byteorder="little").hex()
        return (f"{pub_key}-{n_key}", f"{priv_key}-{n_key}")

    def encrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        e = self.parse_key(key.split("-")[0])
        n = self.parse_key(key.split("-")[1])
        key_size = self._get_size(n)
        data = input.encode()
        result = bytearray()

        for i in range(0, len(data), key_size):
            block = data[i:i + key_size]
            if len(block) < key_size:
                block += b"\x00" * (key_size - len(block))
            block_int = int.from_bytes(block, byteorder="little")
            cipher_int = self._power(block_int, e, n)
            cipher_size = key_size if i + key_size < len(data) else max(1, self._get_size(cipher_int))
            result.extend(cipher_int.to_bytes(cipher_size, byteorder="little"))
        return result.hex()

    def decrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        d = self.parse_key(key.split("-")[0])
        n = self.parse_key(key.split("-")[1])
        key_size = self._get_size(n)
        data = bytes.fromhex(input.rstrip("\r\n"))
        result = bytearray()

        for i in range(0, len(data), key_size):
            block = data[i:i + key_size]
            block_int = int.from_bytes(block, byteorder="little")
            plain_int = self._power(block_int, d, n)
            result.extend(plain_int.to_bytes(key_size, byteorder="little"))
        return bytes(result).rstrip(b"\x00").decode()
