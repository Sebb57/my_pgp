#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# tests
# File description:
# test_subject.py
#

import subprocess
import pytest

from .helpers.helper import *
from .test_xor import XOR_KEY, XOR_EXPECTED, XOR_MESSAGE
from .test_aes import AES_KEY_128, AES_EXPECTED_128, AES_PLAINTEXT
from .test_rsa import RSA_PUBLIC


def test_documented_xor_example():
    result = run_pgp(
        "xor",
        "-c",
        "-b",
        XOR_KEY,
        input_data=XOR_MESSAGE,
    )

    assert_success(result)
    assert result.stdout.strip() == XOR_EXPECTED


def test_documented_aes_example():
    result = run_pgp(
        "aes",
        "-c",
        "-b",
        AES_KEY_128,
        input_data=AES_PLAINTEXT,
    )

    assert_success(result)
    assert result.stdout.strip() == AES_EXPECTED_128


def test_documented_rsa_example():
    result = run_pgp(
        "rsa",
        "-c",
        RSA_PUBLIC,
        input_data="WF\n",
    )

    assert_success(result)
    assert result.stdout.strip() == "8f84"
