#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# ElGamal.py
#

from re import match
import secrets

from .Algo import Algo


class ElGamal(Algo):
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

    def _plain_size(self, p: int) -> int:
        size = self._get_size(p) - 1
        if size < 1:
            raise ValueError("ElGamal prime is too small")
        return size

    def validate_key(self, key: str) -> None:
        if not match(r"^[0-9a-fA-F]+(-[0-9a-fA-F]+){1,2}$", key):
            raise ValueError("Invalid ElGamal key")

        try:
            values = [self.parse_key(part) for part in key.split("-")]
        except (ValueError, TypeError):
            raise ValueError("Invalid ElGamal key") from None

        p = values[-1]
        if p <= 256 or any(value <= 0 or value >= p for value in values[:-1]):
            raise ValueError("Invalid ElGamal key")

    def generate_keys(self, pStr: str, gStr: str) -> tuple[str, str]:
        p_int = self.parse_key(pStr)
        g_int = self.parse_key(gStr)
        if p_int <= 256 or not 1 < g_int < p_int - 1:
            raise ValueError("Invalid ElGamal parameters")

        x = secrets.randbelow(p_int - 2) + 1
        y = self._power(g_int, x, p_int)

        size = self._get_size(p_int)
        x_key = x.to_bytes(size, byteorder="little").hex()
        y_key = y.to_bytes(size, byteorder="little").hex()
        g_key = g_int.to_bytes(size, byteorder="little").hex()
        p_key = p_int.to_bytes(size, byteorder="little").hex()
        return (f"{y_key}-{g_key}-{p_key}", f"{x_key}-{p_key}")

    def encrypt_bytes(self, data: bytes, key: str) -> str:
        parts = key.split("-")
        if len(parts) != 3:
            raise ValueError("ElGamal encryption requires a public key (y-g-p)")
        y, g, p = (self.parse_key(part) for part in parts)
        plain_size = self._plain_size(p)
        cipher_size = self._get_size(p)
        result = bytearray()

        for offset in range(0, len(data), plain_size):
            block = data[offset:offset + plain_size].ljust(plain_size, b"\x00")
            m = int.from_bytes(block, byteorder="little")
            k = secrets.randbelow(p - 2) + 1
            c1 = self._power(g, k, p)
            c2 = (m * self._power(y, k, p)) % p
            result.extend(c1.to_bytes(cipher_size, byteorder="little"))
            result.extend(c2.to_bytes(cipher_size, byteorder="little"))
        return result.hex()

    def decrypt_bytes(self, input: str, key: str) -> bytes:
        parts = key.split("-")
        if len(parts) != 2:
            raise ValueError("ElGamal decryption requires a private key (x-p)")
        x, p = (self.parse_key(part) for part in parts)
        plain_size = self._plain_size(p)
        cipher_size = self._get_size(p)
        data = bytes.fromhex(input.rstrip("\r\n"))
        if len(data) % (2 * cipher_size):
            raise ValueError("ElGamal ciphertext length must be a multiple of twice the key size")
        result = bytearray()

        for offset in range(0, len(data), 2 * cipher_size):
            c1 = int.from_bytes(data[offset:offset + cipher_size], byteorder="little")
            c2 = int.from_bytes(data[offset + cipher_size:offset + 2 * cipher_size], byteorder="little")
            m = (c2 * self._power(c1, p - 1 - x, p)) % p
            if m >= 1 << (8 * plain_size):
                raise ValueError("Invalid ElGamal ciphertext")
            result.extend(m.to_bytes(plain_size, byteorder="little"))
        return bytes(result)

    def encrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        data = input.encode()
        if block_mode:
            p = self.parse_key(key.split("-")[-1])
            if len(data) > self._plain_size(p):
                raise ValueError("message is too long for a single ElGamal block")
        return self.encrypt_bytes(data, key)

    def decrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        if block_mode:
            p = self.parse_key(key.split("-")[-1])
            if len(bytes.fromhex(input.rstrip("\r\n"))) != 2 * self._get_size(p):
                raise ValueError("ciphered message must be a single ElGamal block")
        return self.decrypt_bytes(input, key).rstrip(b"\x00").decode()
