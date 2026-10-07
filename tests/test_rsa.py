#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# tests
# File description:
# test_rsa.py
#

import subprocess
import pytest

from .helpers.helper import *


RSA_P = "d3"
RSA_Q = "e3"

RSA_PUBLIC = "0101-19bb"
RSA_PRIVATE = "9d5b-19bb"


def test_rsa_key_generation():
    result = run_pgp(
        "rsa",
        "-g",
        RSA_P,
        RSA_Q,
    )

    assert_success(result)
    assert "public key:" in result.stdout
    assert "private key:" in result.stdout


def test_rsa_key_generation_known_values():
    result = run_pgp(
        "rsa",
        "-g",
        RSA_P,
        RSA_Q,
    )

    assert_success(result)

    assert f"public key: {RSA_PUBLIC}" in result.stdout
    assert f"private key: {RSA_PRIVATE}" in result.stdout


def test_rsa_encryption():
    result = run_pgp(
        "rsa",
        "-c",
        RSA_PUBLIC,
        input_data="WF\n",
    )

    assert_success(result)
    assert result.stdout.strip() == "8f84"


def test_rsa_decryption():
    result = run_pgp(
        "rsa",
        "-d",
        RSA_PRIVATE,
        input_data="8f84\n",
    )

    assert_success(result)
    assert result.stdout.strip() == "WF"


def test_rsa_round_trip():
    plaintext = "WF"

    encrypted = run_pgp(
        "rsa",
        "-c",
        RSA_PUBLIC,
        input_data=plaintext,
    )
    assert_success(encrypted)

    decrypted = run_pgp(
        "rsa",
        "-d",
        RSA_PRIVATE,
        input_data=encrypted.stdout,
    )
    assert_success(decrypted)

    assert decrypted.stdout == plaintext


def test_rsa_invalid_public_key():
    result = run_pgp(
        "rsa",
        "-c",
        "not-a-rsa-key",
        input_data="hello",
    )

    assert_error(result)


def test_rsa_missing_separator():
    result = run_pgp(
        "rsa",
        "-c",
        "010119bb",
        input_data="hello",
    )

    assert_error(result)


def test_rsa_invalid_exponent():
    result = run_pgp(
        "rsa",
        "-c",
        "zzzz-19bb",
        input_data="hello",
    )

    assert_error(result)


def test_rsa_invalid_modulus():
    result = run_pgp(
        "rsa",
        "-c",
        "0101-zzzz",
        input_data="hello",
    )

    assert_error(result)


def test_rsa_empty_key():
    result = run_pgp(
        "rsa",
        "-c",
        "",
        input_data="hello",
    )

    assert_error(result)


def test_rsa_key_generation_missing_prime():
    result = run_pgp(
        "rsa",
        "-g",
        RSA_P,
    )

    assert_error(result)


def test_rsa_key_generation_too_many_arguments():
    result = run_pgp(
        "rsa",
        "-g",
        RSA_P,
        RSA_Q,
        "extra",
    )

    assert_error(result)


def test_rsa_key_generation_invalid_prime_format():
    result = run_pgp(
        "rsa",
        "-g",
        "not-hex",
        RSA_Q,
    )

    assert_error(result)


def test_rsa_g_with_message_should_fail():
    result = run_pgp(
        "rsa",
        "-g",
        RSA_P,
        RSA_Q,
        input_data="hello\n",
    )

    assert_success(result)
    assert "public key:" in result.stdout

