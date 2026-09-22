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


class ArgumentParserPGP(argparse.ArgumentParser):
    def error(self, message):
        print(f"Error: {message}", file=sys.stderr)
        sys.exit(84)

    def exit(self, status=0, message=None):
        if message:
            print(message, file=sys.stderr)
        sys.exit(84)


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
        help="Generate RSA public/private key pair from prime numbers P and Q"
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

    return parser.parse_args()

def main():
    args = parse_arguments()
    algo: Algo = AlgoFactory().create(args.crypto_system)

    try:
        if args.g:
            p, q = args.g
            # public_key, private_key = algo.generate_keys(p, q) #TODO: make key generation
            # print(f"public key: {public_key}")
            # print(f"private key: {private_key}")
            return

        message = sys.stdin.read()
        message = message[:-1] if message.endswith("\n") else message

        if args.c:
            result = algo.encrypt(message, args.key, args.b)
        elif args.d:
            result = algo.decrypt(message, args.key, args.b)
        else:
            sys.exit(84)
        print(result, end="")

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(84)

if __name__ == "__main__":
    main()
