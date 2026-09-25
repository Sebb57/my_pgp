#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# AlgoFactory.py
#

from .algorithms.AES import AES
from .algorithms.Algo import Algo
from .algorithms.XOR import XOR
from .constants import AlgoName


class AlgoFactory:
    @staticmethod
    def create(algo: AlgoName) -> Algo:
        algorithms = {
            AlgoName.AES.value: AES,
            AlgoName.XOR.value: XOR,
        }

        if algo not in algorithms:
            raise ValueError(f"Unknown algorithm: {algo}")
        return algorithms[algo]()
