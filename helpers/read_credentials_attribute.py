#!/usr/bin/env python3
"""Read Windows Credential Roaming attributes from Active Directory.

The script connects to a domain controller, reads msPKIDPAPIMasterKeys and
msPKIAccountCredentials for one account, prints a summary and saves the raw
attributes as an LDIF file that the other tools in this kit can read.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys

# Allow running this file directly from the helpers directory.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from helpers.ad_client import (
    add_connection_arguments,
    fetch_roaming_attributes,
    prepare_config,
)
from helpers.roaming import (
    ATTRIBUTE_ACCOUNT_CREDENTIALS,
    ATTRIBUTE_MASTER_KEYS,
    ATTRIBUTE_TIMESTAMP,
    summarize_token,
    write_roaming_file,
)


def save_tokens(directory: str, tokens) -> None:
    """Write the payload of every token to its own file."""
    os.makedirs(directory, exist_ok=True)
    for token in tokens:
        identifier = token.identifier.replace("/", "_").replace("\\", "_")
        name = f"type{token.token_type}_{identifier}"
        path = os.path.join(directory, name)
        with open(path, "wb") as token_file:
            token_file.write(token.data)
        print(f"    data -> {path}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Read msPKIDPAPIMasterKeys and msPKIAccountCredentials from "
            "Active Directory"
        )
    )
    parser.add_argument(
        "identity",
        help="sAMAccountName, userPrincipalName or distinguished name",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="LDIF output file (default <account>_roaming.ldif)",
    )
    parser.add_argument(
        "--dn",
        action="store_true",
        help="Treat the identity as a distinguished name",
    )
    parser.add_argument(
        "--search-base",
        help="LDAP base for the user search (default the domain naming context)",
    )
    parser.add_argument(
        "--save-tokens",
        metavar="DIRECTORY",
        help="Also save the payload of every token in this directory",
    )
    add_connection_arguments(parser)
    args = parser.parse_args()

    if (
        not args.username
        and not args.dn
        and "=" not in args.identity
        and not (args.ccache or args.kirbi or args.keytab or args.pfx)
    ):
        args.username = args.identity
    if not args.domain and "\\" in args.identity:
        args.domain = args.identity.split("\\", 1)[0]

    try:
        config = prepare_config(args)
        result = asyncio.run(
            fetch_roaming_attributes(
                config,
                args.identity,
                distinguished_name=args.dn,
                search_base=args.search_base,
            )
        )
    except Exception as error:  # noqa: BLE001 - command line tool
        print(f"Error: {error}", file=sys.stderr)
        return 1

    attributes: dict[str, list[bytes]] = {}
    if result["master_keys"]:
        attributes[ATTRIBUTE_MASTER_KEYS] = result["master_keys"]
    if result["account_credentials"]:
        attributes[ATTRIBUTE_ACCOUNT_CREDENTIALS] = result[
            "account_credentials"
        ]
    if result["roaming_timestamp"]:
        attributes[ATTRIBUTE_TIMESTAMP] = [result["roaming_timestamp"]]

    # Metadata makes the LDIF self contained for the offline tools.
    if result["sid"]:
        attributes["objectSid"] = [
            _sid_bytes(result["sid"])
        ]
    if result["sam_account_name"]:
        attributes["sAMAccountName"] = [
            result["sam_account_name"].encode("utf-8")
        ]
    if result["user_principal_name"]:
        attributes["userPrincipalName"] = [
            result["user_principal_name"].encode("utf-8")
        ]

    account = (
        result["sam_account_name"]
        or args.identity.split("\\")[-1].split("@")[0]
    )
    output_path = args.output or f"{account}_roaming.ldif"
    write_roaming_file(output_path, result["distinguished_name"], attributes)

    print(f"[*] Distinguished name: {result['distinguished_name']}")
    print(f"[*] Account name      : {result['sam_account_name']}")
    print(f"[*] Security identifier: {result['sid']}")
    print(
        f"[*] Master key values : {len(result['master_keys'])}"
        f" ({sum(1 for token in result['tokens'] if token.token_type == 0)}"
        " master key tokens)"
    )
    print(
        f"[*] Account credentials: {len(result['account_credentials'])}"
    )
    print(f"[+] Wrote {output_path}")

    if result["tokens"]:
        print("[*] Tokens:")
        for token in result["tokens"]:
            print(f"    {summarize_token(token)}")

    if args.save_tokens:
        save_tokens(args.save_tokens, result["tokens"])

    return 0


def _sid_bytes(sid: str) -> bytes:
    """Convert S-R-I-S text back to the binary objectSid representation."""
    parts = sid.split("-")
    if len(parts) < 3 or parts[0] != "S":
        return sid.encode("utf-8")
    revision = int(parts[1])
    authority = int(parts[2])
    sub_authorities = [int(part) for part in parts[3:]]
    value = bytearray([revision, len(sub_authorities)])
    value.extend(authority.to_bytes(6, "big"))
    for sub_authority in sub_authorities:
        value.extend(sub_authority.to_bytes(4, "little"))
    return bytes(value)


if __name__ == "__main__":
    sys.exit(main())
