#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# AlgoFactory.py
#

from .algorithms.AES import AES
from .algorithms.Algo import Algo
from .algorithms.ELGAMAL import ElGamal
from .algorithms.PGP_AES import PGP_AES
from .algorithms.PGP_XOR import PGP_XOR
from .algorithms.RSA import RSA
from .algorithms.XOR import XOR
from .constants import AlgoName


class AlgoFactory:
    @staticmethod
    def create(algo: AlgoName) -> Algo:
        algorithms = {
            AlgoName.AES.value: AES,
            AlgoName.XOR.value: XOR,
            AlgoName.RSA.value: RSA,
            AlgoName.PGP_XOR.value: PGP_XOR,
            AlgoName.PGP_AES.value: PGP_AES,
            AlgoName.ELGAMAL.value: ElGamal,
        }

        if algo not in algorithms:
            raise ValueError(f"Unknown algorithm: {algo}")
        return algorithms[algo]()
