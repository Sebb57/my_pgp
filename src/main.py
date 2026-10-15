#!/usr/bin/env python3
#
# EPITECH PROJECT, 2026
# my_PGP
# File description:
# main.py
#

import argparse
import sys

from .AlgoFactory import AlgoFactory
from .algorithms.Algo import Algo
from .constants import AlgoName

ERROR = 84
SUCCESS = 0

class ArgumentParserPGP(argparse.ArgumentParser):
    def error(self, message) -> None:
        print(f"Error: {message}", file=sys.stderr)
        sys.exit(ERROR)

    def exit(self, status=SUCCESS, message=None) -> None:
        if message:
            stream = sys.stderr if status else sys.stdout
            print(message, file=stream, end="\n")
        sys.exit(status)

def parse_arguments():
    parser = ArgumentParserPGP(
        usage="./my_pgp CRYPTO_SYSTEM MODE [OPTIONS] [key]",
        add_help=True
    )

    parser.add_argument(
        "crypto_system",
        choices=[algo.value for algo in AlgoName],
        help="Cryptographic system"
    )

    mode = parser.add_mutually_exclusive_group(required=True)

    mode.add_argument(
        "-c",
        action="store_true",
        help="MESSAGE is clear and we want to cipher it"
    )

    mode.add_argument(
        "-d",
        action="store_true",
        help="MESSAGE is ciphered and we want to decipher it"
    )

    mode.add_argument(
        "-g",
        nargs=2,
        metavar=("P", "Q"),
        help="Generate RSA/ELGAMAL public/private key pair from prime numbers P and Q/G"
    )

    parser.add_argument(
        "-b",
        action="store_true",
        help="Use only one block"
    )

    parser.add_argument(
        "key",
        nargs="?",
        help="Key used to cipher/decipher MESSAGE"
    )

    args = parser.parse_args()

    if args.g is not None and args.key is not None:
        parser.error("key must not be provided when using -g")

    if args.g is None and args.key is None:
        parser.error("key is required when using -c or -d")

    return args

def main() -> None:
    args = parse_arguments()
    algo: Algo = AlgoFactory().create(args.crypto_system)

    try:
        if args.g:
            p, q = args.g
            public_key, private_key = algo.generate_keys(p, q)
            print(f"public key: {public_key}")
            print(f"private key: {private_key}")
            return

        if args.key:
            algo.validate_key(args.key)

        message = sys.stdin.read()
        message = message[:-1] if message.endswith("\n") else message

        if args.c:
            result = algo.encrypt(message, args.key, args.b)
        elif args.d:
            result = algo.decrypt(message, args.key, args.b)
        else:
            sys.exit(ERROR)
        print(result, end="\n")

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(ERROR)

if __name__ == "__main__":
    main()
