#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# tests
# File description:
# test_help.py
#

import subprocess
import pytest

from .helpers.helper import *


def test_help():
    result = run_pgp("-h")

    assert_success(result)
    assert "usage" in result.stdout
    assert "./my_pgp CRYPTO_SYSTEM MODE" in result.stdout


def test_missing_arguments():
    result = run_pgp()

    assert_error(result)


def test_unknown_crypto_system():
    result = run_pgp("banana", "-c", input_data="hello")

    assert_error(result)


def test_unknown_mode():
    result = run_pgp("xor", "-x", input_data="hello")

    assert_error(result)


def test_unknown_option():
    result = run_pgp("xor", "-c", "-z", input_data="hello")

    assert_error(result)


def test_missing_mode():
    result = run_pgp("xor")

    assert_error(result)


def test_missing_key():
    result = run_pgp("xor", "-c", input_data="hello")

    assert_error(result)


def test_key_without_crypto_system():
    result = run_pgp("-c", "1234", input_data="hello")

    assert_error(result)

