#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# tests
# File description:
# test_pgp.py
#

import subprocess
import pytest

from .helpers.helper import *
from .test_aes import AES_KEY_128, AES_PLAINTEXT
from .test_rsa import RSA_PUBLIC


PGP_AES_SYMMETRIC_KEY = AES_KEY_128

PGP_RSA_PUBLIC = (
    "010001-c9f91a9ff3bd6d84005b9cc8448296330bd23480f8cf8b36fd4edd0a8cd925de139a0076b962f"
    "4d57f50d6f9e64e7c41587784488f923dd60136c763fd602fb3"
)

PGP_RSA_PRIVATE = (
    "81b08f4eb6dd8a4dd21728e5194dfc4e349829c9991c8b5e44b31e6ceee1e56a11d66ef23389be92ef7"
    "a4178470693f509c90b86d4a1e1831056ca0757f3e209-c9f91a9ff3bd6d84005b9cc8448296330bd23480f8cf8b36fd"
    "4edd0a8cd925de139a0076b962f4d57f50d6f9e64e7c41587784488f923dd60136c763fd602fb3"
)


def test_pgp_aes_encryption():
    key = f"{PGP_AES_SYMMETRIC_KEY}:{PGP_RSA_PUBLIC}"

    result = run_pgp(
        "pgp-aes",
        "-c",
        "-b",
        key,
        input_data=AES_PLAINTEXT,
    )

    assert_success(result)

    lines = result.stdout.strip().splitlines()

    assert len(lines) == 2
    assert all(lines)


def test_pgp_aes_round_trip():
    key_encrypt = f"{PGP_AES_SYMMETRIC_KEY}:{PGP_RSA_PUBLIC}"

    encrypted = run_pgp(
        "pgp-aes",
        "-c",
        "-b",
        key_encrypt,
        input_data=AES_PLAINTEXT,
    )
    assert_success(encrypted)

    encrypted_lines = encrypted.stdout.strip().splitlines()

    assert len(encrypted_lines) == 2

    encrypted_symmetric_key = encrypted_lines[0]
    encrypted_message = encrypted_lines[1]

    key_decrypt = f"{encrypted_symmetric_key}:{PGP_RSA_PRIVATE}"

    decrypted = run_pgp(
        "pgp-aes",
        "-d",
        "-b",
        key_decrypt,
        input_data=encrypted_message + "\n",
    )

    assert_success(decrypted)
    assert decrypted.stdout == AES_PLAINTEXT


def test_pgp_missing_colon():
    result = run_pgp(
        "pgp-aes",
        "-c",
        "00112233",
        input_data="hello",
    )

    assert_error(result)


def test_pgp_multiple_colons():
    result = run_pgp(
        "pgp-aes",
        "-c",
        "00112233:0101-19bb:extra",
        input_data="hello",
    )

    assert_error(result)


def test_pgp_invalid_symmetric_key():
    result = run_pgp(
        "pgp-aes",
        "-c",
        f"not-hex:{RSA_PUBLIC}",
        input_data="hello",
    )

    assert_error(result)


def test_pgp_invalid_rsa_key():
    result = run_pgp(
        "pgp-aes",
        "-c",
        f"{AES_KEY_128}:not-a-key",
        input_data="hello",
    )

    assert_error(result)


def test_pgp_empty_symmetric_key():
    result = run_pgp(
        "pgp-aes",
        "-c",
        f":{RSA_PUBLIC}",
        input_data="hello",
    )

    assert_error(result)


def test_pgp_empty_rsa_key():
    result = run_pgp(
        "pgp-aes",
        "-c",
        f"{AES_KEY_128}:",
        input_data="hello",
    )

    assert_error(result)

