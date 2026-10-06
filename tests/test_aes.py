#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# tests
# File description:
# test_aes.py
#

import subprocess
import pytest

from .helpers.helper import *


AES_KEY_128 = "57696e74657220697320636f6d696e67"
AES_PLAINTEXT = "All men must die\n"
AES_EXPECTED_128 = "744ce22c385958348f0df26eceb62eef"


def test_aes_128_block_encryption():
    result = run_pgp(
        "aes",
        "-c",
        "-b",
        AES_KEY_128,
        input_data=AES_PLAINTEXT,
    )

    assert_success(result)
    assert result.stdout.strip() == AES_EXPECTED_128


def test_aes_128_block_decryption():
    result = run_pgp(
        "aes",
        "-d",
        "-b",
        AES_KEY_128,
        input_data=AES_EXPECTED_128 + "\n",
    )

    assert_success(result)
    assert result.stdout == AES_PLAINTEXT


def test_aes_128_round_trip():
    plaintext = "Hello AES!"

    encrypted = run_pgp(
        "aes",
        "-c",
        AES_KEY_128,
        input_data=plaintext,
    )
    assert_success(encrypted)

    decrypted = run_pgp(
        "aes",
        "-d",
        AES_KEY_128,
        input_data=encrypted.stdout,
    )
    assert_success(decrypted)

    assert decrypted.stdout.startswith(plaintext)


@pytest.mark.parametrize(
    "key",
    [
        # AES-192
        "00112233445566778899aabbccddeeff0011223344556677",

        # AES-256
        "00112233445566778899aabbccddeeff"
        "00112233445566778899aabbccddeeff",
    ],
)
def test_aes_supported_key_sizes(key):
    result = run_pgp(
        "aes",
        "-c",
        key,
        input_data="hello",
    )

    assert_success(result)


@pytest.mark.parametrize(
    "key",
    [
        "",
        "00",
        "00112233445566778899aabbccddeeff00",
        "00112233445566778899aabbccddeeff0011223344556677ff",
        "not-hex",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    ],
)
def test_aes_invalid_key_sizes_or_values(key):
    result = run_pgp(
        "aes",
        "-c",
        key,
        input_data="hello",
    )

    assert_error(result)


def test_aes_invalid_ciphertext():
    result = run_pgp(
        "aes",
        "-d",
        AES_KEY_128,
        input_data="this-is-not-a-valid-hex-ciphertext\n",
    )

    assert_error(result)

