#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# Algo.py
#

from abc import ABC, abstractmethod


class Algo(ABC):
    """
    Interface for all algorithms.
    """
    @staticmethod
    def parse_key(value: str) -> int:
        return int.from_bytes(bytes.fromhex(value), byteorder="little")

    @abstractmethod
    def encrypt(self, input_text: str, key_hex: str, block_mode: bool = False) -> str:
        """Encrypt a message based on a key."""
        pass

    @abstractmethod
    def decrypt(self, hex_input: str, key_hex: str, block_mode: bool = False) -> str:
        """Decrypt a message based on a key."""
        pass

