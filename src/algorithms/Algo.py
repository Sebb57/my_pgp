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

    @abstractmethod
    def encrypt(self, input: str, key: str) -> str:
        """Encrypt a message based on a key."""
        pass

    @abstractmethod
    def decrypt(self, input: str, key: str) -> str:
        """Decrypt a message based on a key."""
        pass

