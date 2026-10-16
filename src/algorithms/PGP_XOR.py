#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# PGP_XOR.py
#

from .Algo import Algo
from .RSA import RSA
from .XOR import XOR


class PGP_XOR(Algo):
    @staticmethod
    def _split_key(key: str) -> tuple[str, str]:
        if not key or ":" not in key:
            raise ValueError("Key must have the format SYMMETRIC_KEY:RSA_KEY")
        try:
            session_key, rsa_key = key.split(":", 1)
            bytes.fromhex(session_key)
        except ValueError:
            raise ValueError("Key must have the format SYMMETRIC_KEY:RSA_KEY")
        return session_key, rsa_key

    @staticmethod
    def _ciphered_message(input: str, encrypted_key: str) -> str:
        lines = input.split()
        if len(lines) > 1 and lines[0].lower() == encrypted_key.lower():
            lines = lines[1:]
        return "".join(lines)

    def validate_key(self, key: str) -> None:
        try:
            session_key, rsa_key = self._split_key(key)
            XOR().validate_key(session_key)
            RSA().validate_key(rsa_key)
        except ValueError:
            raise ValueError("Invalid key")

    def encrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        session_key, rsa_key = self._split_key(key)
        encrypted_data = XOR().encrypt(input, session_key, block_mode)
        encrypted_key = RSA().encrypt_bytes(bytes.fromhex(session_key), rsa_key)
        return f"{encrypted_key}\n{encrypted_data}"

    def decrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        encrypted_key, rsa_key = self._split_key(key)
        message = self._ciphered_message(input, encrypted_key)
        session_key_bytes = RSA().decrypt_bytes(encrypted_key, rsa_key)
        if block_mode:
            session_key_bytes = session_key_bytes.ljust(len(bytes.fromhex(message)), b"\x00")
        if not session_key_bytes:
            raise ValueError("Invalid encrypted XOR session key")
        return XOR().decrypt(message, session_key_bytes.hex(), block_mode)
