#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# tests
# File description:
# test_edge_cases.py
#

import subprocess
import pytest

from .helpers.helper import *
from .test_xor import XOR_KEY
from .test_aes import AES_KEY_128


@pytest.mark.parametrize(
    "message",
    [
        "\n",
        "a",
        "hello",
        "1234567890",
        "A" * 16,
        "A" * 31,
        "A" * 32,
        "special !@#$%^&*()",
        "unicode: café",
    ],
)
def test_xor_stream_does_not_crash(message):
    result = run_pgp(
        "xor",
        "-c",
        XOR_KEY,
        input_data=message,
    )

    assert result.returncode in (0, 84)


@pytest.mark.parametrize(
    "message",
    [
        "",
        "a",
        "hello",
        "A" * 16,
        "A" * 31,
        "A" * 32,
        "A" * 1000,
    ],
)
def test_aes_stream_does_not_crash(message):
    result = run_pgp(
        "aes",
        "-c",
        AES_KEY_128,
        input_data=message,
    )

    assert result.returncode in (0, 84)

