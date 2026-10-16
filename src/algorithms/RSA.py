#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# RSA.py
#

import os
from math import gcd, isqrt
from re import match

from .Algo import Algo

FERMAT_PRIMES = (65537, 257, 17, 5, 3)
WINDOW_BITS = 5
PARALLEL_MIN_BITS = 2048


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

    def _chunk_size(self, n: int) -> int:
        chunk_size = self._get_size(n) - 1
        if chunk_size < 1:
            raise ValueError("RSA modulus is too small")
        return chunk_size

    def _square_multiply(self, base: int, expo: int, m: int) -> int:
        res = 1
        base = base % m
        while expo > 0:
            if expo & 1:
                res = (res * base) % m
            base = (base * base) % m
            expo = expo // 2
        return res

    def _power(self, base: int, expo: int, m: int) -> int:
        if m % 2 == 0:
            return self._square_multiply(base, expo, m)

        r = m.bit_length()
        mask = (1 << r) - 1
        m_neg_inv = -self._mod_inverse(m, 1 << r) & mask

        def reduce(t: int) -> int:
            t = (t + ((t & mask) * m_neg_inv & mask) * m) >> r
            return t - m if t >= m else t

        table = [(1 << r) % m, (base << r) % m]
        for _ in range(2, 1 << WINDOW_BITS):
            table.append(reduce(table[-1] * table[1]))

        res = table[0]
        top = max(expo.bit_length() - 1, 0) // WINDOW_BITS * WINDOW_BITS
        for shift in range(top, -1, -WINDOW_BITS):
            for _ in range(WINDOW_BITS):
                res = reduce(res * res)
            digit = (expo >> shift) & ((1 << WINDOW_BITS) - 1)
            if digit:
                res = reduce(res * table[digit])
        return reduce(res)

    def _recover_primes(self, d: int, n: int) -> tuple[int, int] | None:
        half_bits = n.bit_length() // 2 + 2
        for e in FERMAT_PRIMES:
            ed_minus_one = e * d - 1
            for k in range(1, e):
                if ed_minus_one % k:
                    continue
                carmichael = ed_minus_one // k
                if carmichael <= 0:
                    continue
                total = n % carmichael + 1
                if total.bit_length() > half_bits or total * total < 4 * n:
                    continue
                root = isqrt(total * total - 4 * n)
                p, q = (total + root) // 2, (total - root) // 2
                if q > 2 and p != q and p * q == n:
                    return p, q
        return None

    def _parallel_powers(self, first: tuple[int, int, int], second: tuple[int, int, int]) -> tuple[int, int]:
        size = self._get_size(second[2])
        try:
            read_fd, write_fd = os.pipe()
        except OSError:
            return self._power(*first), self._power(*second)
        try:
            pid = os.fork()
        except (AttributeError, OSError):
            os.close(read_fd)
            os.close(write_fd)
            return self._power(*first), self._power(*second)

        if pid == 0:
            try:
                os.close(read_fd)
                with os.fdopen(write_fd, "wb") as pipe:
                    pipe.write(self._power(*second).to_bytes(size, byteorder="little"))
            finally:
                os._exit(0)

        os.close(write_fd)
        first_res = self._power(*first)
        with os.fdopen(read_fd, "rb") as pipe:
            data = pipe.read()
        os.waitpid(pid, 0)
        if len(data) != size:
            return first_res, self._power(*second)
        return first_res, int.from_bytes(data, byteorder="little")

    def _private_power(self, value: int, d: int, n: int, primes: tuple[int, int] | None) -> int:
        if primes is None:
            return self._power(value, d, n)

        p, q = primes
        p_job = (value % p, d % (p - 1) or p - 1, p)
        q_job = (value % q, d % (q - 1) or q - 1, q)
        if p.bit_length() > PARALLEL_MIN_BITS:
            m_p, m_q = self._parallel_powers(p_job, q_job)
        else:
            m_p, m_q = self._power(*p_job), self._power(*q_job)
        h = (m_p - m_q) * self._mod_inverse(q, p) % p
        return m_q + h * q

    def validate_key(self, key: str) -> None:
        if not match(r"^[0-9a-fA-F]+-[0-9a-fA-F]+$", key):
            raise ValueError("Invalid RSA key")

        try:
            exp_text, mod_text = key.split("-", 1)
            exponent = self.parse_key(exp_text)
            modulus = self.parse_key(mod_text)
        except (ValueError, TypeError):
            raise ValueError("Invalid RSA key") from None

        if exponent <= 0 or modulus <= 1:
            raise ValueError("Invalid RSA key")

    def encrypt_bytes(self, data: bytes, key: str) -> str:
        e_text, n_text = key.split("-", 1)
        e = self.parse_key(e_text)
        n = self.parse_key(n_text)
        block_size = self._get_size(n)
        if int.from_bytes(data, byteorder="little") < n:
            chunk_size = max(len(data), 1)
        else:
            chunk_size = self._chunk_size(n)
        result = bytearray()
        for offset in range(0, len(data), chunk_size):
            value = int.from_bytes(data[offset:offset + chunk_size], byteorder="little")
            cipher = self._power(value, e, n)
            last = offset + chunk_size >= len(data)
            cipher_size = max(1, self._get_size(cipher)) if last else block_size
            result.extend(cipher.to_bytes(cipher_size, byteorder="little"))
        return result.hex()

    def decrypt_bytes(self, input: str, key: str) -> bytes:
        d_text, n_text = key.split("-", 1)
        d = self.parse_key(d_text)
        n = self.parse_key(n_text)
        block_size = self._get_size(n)
        data = bytes.fromhex(input.rstrip("\r\n"))
        primes = self._recover_primes(d, n)
        result = bytearray()
        for offset in range(0, len(data), block_size):
            value = int.from_bytes(data[offset:offset + block_size], byteorder="little")
            plain = self._private_power(value, d, n, primes)
            if offset + block_size < len(data):
                result.extend(plain.to_bytes(self._chunk_size(n), byteorder="little"))
            else:
                result.extend(plain.to_bytes(self._get_size(plain), byteorder="little"))
        return bytes(result)

    def generate_keys(self, pStr: str, qStr: str) -> tuple[str, str]:
        p_int = self.parse_key(pStr)
        q_int = self.parse_key(qStr)
        n = p_int * q_int

        e = 0
        lambda_n = (p_int - 1) * (q_int - 1) // gcd(p_int - 1, q_int - 1)
        for candidate in FERMAT_PRIMES:
            if candidate < lambda_n and gcd(candidate, lambda_n) == 1:
                e = candidate
                break
        d = self._mod_inverse(e, lambda_n)

        pub_key = e.to_bytes(self._get_size(e), byteorder="little").hex()
        priv_key = d.to_bytes(self._get_size(d), byteorder="little").hex()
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
        primes = self._recover_primes(d, n)
        result = bytearray()

        for i in range(0, len(data), key_size):
            block = data[i:i + key_size]
            block_int = int.from_bytes(block, byteorder="little")
            plain_int = self._private_power(block_int, d, n, primes)
            result.extend(plain_int.to_bytes(key_size, byteorder="little"))
        return bytes(result).rstrip(b"\x00").decode()
