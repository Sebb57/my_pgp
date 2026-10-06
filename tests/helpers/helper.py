#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# helpers.py
#

import subprocess
import pytest


BINARY = "./my_pgp"


def run_pgp(*args, input_data="", timeout=5):
    """
    Run ./my_pgp and return the CompletedProcess.
    """
    return subprocess.run(
        [BINARY, *args],
        input=input_data,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def assert_success(result):
    assert result.returncode == 0, (
        f"Expected return code 0, got {result.returncode}\n"
        f"stdout:\n{result.stdout}\n"
        f"stderr:\n{result.stderr}"
    )


def assert_error(result):
    assert result.returncode == 84, (
        f"Expected return code 84, got {result.returncode}\n"
        f"stdout:\n{result.stdout}\n"
        f"stderr:\n{result.stderr}"
    )
