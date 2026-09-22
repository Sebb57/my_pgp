#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# XOR.py
#

from .Algo import Algo


class XOR(Algo):
    def encrypt(self, input: str, key: str) -> str:
        return f"xor encrypt: {input}, key: {key}"

    def decrypt(self, input: str, key: str) -> str:
        return f"xor decrypt: {input}, key: {key}"

