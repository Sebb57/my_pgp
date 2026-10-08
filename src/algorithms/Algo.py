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
    def validate_key(self, key: str) -> None:
        """Checks if the given key is valid"""
        pass

    @abstractmethod
    def encrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        """Encrypt a message based on a key."""
        pass

    @abstractmethod
    def decrypt(self, input: str, key: str, block_mode: bool = False) -> str:
        """Decrypt a message based on a key."""
        pass

