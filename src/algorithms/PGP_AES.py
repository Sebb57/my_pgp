#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# PGP_AES.py
#

import secrets

from .AES import AES
from .Algo import Algo
from .RSA import RSA


class PGP_AES(Algo):
    def encrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        session_key = secrets.token_bytes(32).hex()
        encrypted_data = AES().encrypt(input, session_key, block_mode)
        encrypted_key = RSA().encrypt(session_key, key)
        return f"{encrypted_data}\n{encrypted_key}"

    def decrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        try:
            encrypted_data, encrypted_key = input.rstrip("\r\n").split("\n", 1)
            encrypted_key = encrypted_key.rstrip("\r")
        except ValueError:
            raise ValueError("PGP input must contain data and encrypted session key")

        session_key = RSA().decrypt(encrypted_key, key).rstrip("\x00")
        if len(session_key) != 64:
            raise ValueError("Invalid encrypted AES session key")
        bytes.fromhex(session_key)
        return AES().decrypt(encrypted_data, session_key, block_mode)
