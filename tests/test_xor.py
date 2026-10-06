#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# tests
# File description:
# test_xor.py
#

import subprocess
import pytest

from .helpers.helper import *


XOR_KEY = "576861742069732064656164206d6179206e6576657220646965"
XOR_MESSAGE = "You know nothing, Jon Snow\n"
XOR_EXPECTED = "20070f2700071c6a4449060a490515164e4e12190b190011063c"


def test_xor_block_encryption():
    result = run_pgp(
        "xor",
        "-c",
        "-b",
        XOR_KEY,
        input_data=XOR_MESSAGE,
    )

    assert_success(result)
    assert result.stdout.strip() == XOR_EXPECTED


def test_xor_block_decryption():
    result = run_pgp(
        "xor",
        "-d",
        "-b",
        XOR_KEY,
        input_data=XOR_EXPECTED + "\n",
    )

    assert_success(result)
    assert result.stdout == XOR_MESSAGE


def test_xor_encrypt_then_decrypt():
    plaintext = "Hello XOR!"

    encrypted = run_pgp(
        "xor",
        "-c",
        XOR_KEY,
        input_data=plaintext,
    )
    assert_success(encrypted)

    decrypted = run_pgp(
        "xor",
        "-d",
        XOR_KEY,
        input_data=encrypted.stdout,
    )
    assert_success(decrypted)

    assert decrypted.stdout.startswith(plaintext)


def test_xor_empty_message():
    result = run_pgp(
        "xor",
        "-c",
        XOR_KEY,
        input_data="",
    )

    assert_success(result)


def test_xor_invalid_hex_key():
    result = run_pgp(
        "xor",
        "-c",
        "this-is-not-hex",
        input_data="hello",
    )

    assert_error(result)


def test_xor_odd_length_hex_key():
    result = run_pgp(
        "xor",
        "-c",
        "123",
        input_data="hello",
    )

    assert_error(result)


def test_xor_empty_key():
    result = run_pgp(
        "xor",
        "-c",
        "",
        input_data="hello",
    )

    assert_error(result)


def test_xor_block_message_larger_than_key():
    """
    -b means the message and symmetric key must be the same size.
    """
    result = run_pgp(
        "xor",
        "-c",
        "-b",
        "01020304",
        input_data="this message is too long",
    )

    assert_error(result)


def test_xor_block_message_smaller_than_key():
    result = run_pgp(
        "xor",
        "-c",
        "-b",
        "0102030405060708",
        input_data="hi",
    )

    assert_error(result)


def test_xor_double_block_option():
    result = run_pgp(
        "xor",
        "-c",
        "-b",
        "-b",
        XOR_KEY,
        input_data="hello",
    )

    assert_error(result)

