#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# dashboard.py
#

import streamlit as st

from src.AlgoFactory import AlgoFactory
from src.constants import AlgoName

GENERATORS = {
    AlgoName.RSA.value: ("P", "Q"),
    AlgoName.ELGAMAL.value: ("P", "G"),
}

KEY_HINTS = {
    AlgoName.XOR.value: "Hex key, e.g. `6b6579`",
    AlgoName.AES.value: "128, 192 or 256-bit hex key",
    AlgoName.RSA.value: "Cipher: `e-n` (public) · Decipher: `d-n` (private)",
    AlgoName.PGP_XOR.value: "Cipher: `SESSION_KEY:e-n` · Decipher: `CIPHERED_SESSION_KEY:d-n`",
    AlgoName.PGP_AES.value: "Cipher: `SESSION_KEY:e-n` · Decipher: `CIPHERED_SESSION_KEY:d-n`",
    AlgoName.ELGAMAL.value: "Cipher: `y-g-p` (public) · Decipher: `x-p` (private)",
}


def generate_view(algo_name: str, _mode: str) -> None:
    first_label, second_label = GENERATORS[algo_name]
    col1, col2 = st.columns(2)
    first = col1.text_input(f"{first_label} (little-endian hex)")
    second = col2.text_input(f"{second_label} (little-endian hex)")

    if st.button("Generate", type="primary"):
        public_key, private_key = AlgoFactory.create(algo_name).generate_keys(first, second)
        st.text("Public key")
        st.code(public_key, language=None)
        st.text("Private key")
        st.code(private_key, language=None)


def cipher_view(algo_name: str, mode: str) -> None:
    block_mode = st.sidebar.checkbox("Block mode (-b)")
    key = st.text_input("Key")
    st.caption(KEY_HINTS[algo_name])
    message = st.text_area(MODES[mode]["input"])

    if st.button(mode, type="primary"):
        if not key:
            raise ValueError("key is required")
        algo = AlgoFactory.create(algo_name)
        algo.validate_key(key)
        st.code(MODES[mode]["run"](algo, message, key, block_mode), language=None)


MODES = {
    "Cipher": {
        "input": "Clear message",
        "run": lambda algo, *args: algo.encrypt(*args),
        "view": cipher_view,
        "available": lambda _algo_name: True,
    },
    "Decipher": {
        "input": "Ciphered message (hex)",
        "run": lambda algo, *args: algo.decrypt(*args),
        "view": cipher_view,
        "available": lambda _algo_name: True,
    },
    "Generate keys": {
        "view": generate_view,
        "available": lambda algo_name: algo_name in GENERATORS,
    },
}


if __name__ == "__main__":
    st.set_page_config(page_title="my_PGP")
    st.title("my_PGP")

    algo_name = st.sidebar.selectbox("Crypto system", [algo.value for algo in AlgoName])
    mode = st.sidebar.radio("Mode", [m for m, cfg in MODES.items() if cfg["available"](algo_name)])

    try:
        MODES[mode]["view"](algo_name, mode)
    except Exception as e:
        st.error(f"Error: {e}")
