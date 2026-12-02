#!/usr/bin/env python3
"""Print the fields of a Windows Credential Roaming token.

The token can be supplied as hexadecimal text, as a file, or as one or more
values inside an LDIF dump.  This tool only uses the standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys

# Allow running this file directly from the helpers directory.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from helpers.roaming import (
    ATTRIBUTE_ACCOUNT_CREDENTIALS,
    ATTRIBUTE_MASTER_KEYS,
    is_roaming_token,
    parse_hex_blob,
    parse_roaming_token,
    read_ldif_attributes,
    tokens_from_values,
)


def print_token(token) -> None:
    print(f"Token type          : %{token.token_type} ({token.type_name})")
    print(f"Identifier          : {token.identifier}")
    print(f"Modified time       : {token.modified_time.isoformat()}")
    print(
        f"Flags               : 0x{token.flags:04x} "
        f"({', '.join(token.flag_names)})"
    )
    print(f"Provider data size  : {token.provider_data_size}")
    print(f"Data size           : {token.data_size}")
    print(f"SHA1 field          : {token.sha1.hex()}")
    print(f"SHA1 of data        : {hashlib.sha1(token.data).hexdigest()}")
    print(f"SHA1 matches        : {token.sha1_matches}")
    print(f"Data first 16 bytes : {token.data[:16].hex(' ')}")
    print(
        "Provider data       : "
        f"{token.provider_data.hex(' ') if token.provider_data else 'None'}"
    )
    print(
        "Profile path        : "
        f"{token.profile_folder if token.profile_folder else 'None'}"
    )


def load_tokens(args: argparse.Namespace) -> list[bytes]:
    if args.ldif:
        attributes = read_ldif_attributes(args.ldif)
        tokens = []
        for attribute in (ATTRIBUTE_MASTER_KEYS, ATTRIBUTE_ACCOUNT_CREDENTIALS):
            tokens.extend(
                tokens_from_values(attributes.get(attribute.lower(), []))
            )
        return tokens

    if args.token is None:
        raise ValueError("Provide a token, --hex TOKEN or --ldif FILE")

    if args.hex:
        return [parse_hex_blob(args.token)]

    if os.path.exists(args.token):
        with open(args.token, "rb") as token_file:
            return [token_file.read()]

    return [parse_hex_blob(args.token)]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Show the header and payload fields of roaming tokens"
    )
    parser.add_argument(
        "token",
        nargs="?",
        help="Token as hexadecimal text or as a file path",
    )
    parser.add_argument(
        "--hex",
        action="store_true",
        help="Treat the positional argument as hexadecimal text even if a file "
        "with that name exists",
    )
    parser.add_argument(
        "--ldif",
        help="Print every token found in an LDIF dump",
    )
    parser.add_argument(
        "--dump-data",
        metavar="DIRECTORY",
        help="Write the payload of each token to this directory",
    )
    args = parser.parse_args()

    try:
        blobs = load_tokens(args)
        if not blobs:
            raise ValueError("No roaming token found")
        if args.dump_data:
            os.makedirs(args.dump_data, exist_ok=True)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    for index, blob in enumerate(blobs):
        if index:
            print()
        if not is_roaming_token(blob):
            print(f"Error: value {index} is not a roaming token", file=sys.stderr)
            return 1
        token = parse_roaming_token(blob)
        print_token(token)
        if args.dump_data:
            identifier = token.identifier.replace("/", "_").replace("\\", "_")
            path = os.path.join(
                args.dump_data, f"type{token.token_type}_{identifier}"
            )
            with open(path, "wb") as data_file:
                data_file.write(token.data)
            print(f"Data file           : {path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
