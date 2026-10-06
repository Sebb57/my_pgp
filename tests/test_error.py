#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# tests
# File description:
# test_error.py
#

import subprocess
import pytest

from .helpers.helper import *


def test_error_is_written_to_stderr():
    result = run_pgp(
        "definitely-invalid",
        "-c",
        input_data="hello",
    )

    assert_error(result)
    assert result.stderr != ""
