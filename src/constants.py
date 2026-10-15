#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# algo_types.py
#

from enum import Enum


class AlgoName(str, Enum):
    XOR = "xor"
    AES = "aes"
    RSA = "rsa"
    PGP_XOR = "pgp-xor"
    PGP_AES = "pgp-aes"
    ELGAMAL = "elgamal"
