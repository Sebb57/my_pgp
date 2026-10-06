#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# tests
# File description:
# test_parsing.py
#

import subprocess
import pytest

from .helpers.helper import *
from .test_xor import XOR_KEY
from .test_aes import AES_KEY_128
from .test_rsa import RSA_PUBLIC

@pytest.mark.parametrize(
    "args",
    [
        ["-h", "extra"],
        ["xor", "-c", "-d", XOR_KEY],
        ["xor", "-c", "--invalid", XOR_KEY],
        ["xor", "--cipher", XOR_KEY],
        ["aes", "-x", AES_KEY_128],
        ["rsa", "-x", RSA_PUBLIC],
        ["pgp-aes", "-x", f"{AES_KEY_128}:{RSA_PUBLIC}"],
        ["unknown", "-c", "1234"],
        ["xor", "-c"],
        ["aes", "-d"],
        ["rsa", "-c"],
        ["pgp-aes", "-d"],
    ],
)
def test_invalid_cli_parsing(args):
    result = run_pgp(*args, input_data="hello\n")

    assert_error(result)


