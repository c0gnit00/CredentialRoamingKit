#!/usr/bin/env python3
"""Decrypt the Credential Roaming tokens of one or more accounts.

The script reads the LDIF file written by read_credentials_attribute.py (or a
single roaming token) and rebuilds a Windows profile tree from every token
type, decrypting DPAPI protected blobs with a master key.  Recovered private
keys and certificates are written as PEM and paired into PFX files when their
public keys match.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from typing import Any

from cryptography.x509.oid import NameOID

from helpers.dpapi_tools import (
    ENTROPY_CAPI_EXPORT_FLAGS,
    ENTROPY_CNG_PRIVATE_KEY,
    ENTROPY_CNG_PRIVATE_PROPERTIES,
    build_pfx,
    certificate_to_pem,
    decrypt_dpapi_blob,
    describe_certificate,
    describe_key,
    key_to_pem,
    parse_capi_key_file,
    parse_certificate_record,
    parse_certificate_request_record,
    parse_cng_key_blob,
    parse_cng_transport,
    rsa2_to_key,
)
from helpers.roaming import (
    ATTRIBUTE_ACCOUNT_CREDENTIALS,
    ATTRIBUTE_MASTER_KEYS,
    is_roaming_token,
    parse_roaming_token,
    read_ldif_attributes,
    sid_to_string,
    tokens_from_values,
)

ALL_ENTROPIES = (
    None,
    ENTROPY_CAPI_EXPORT_FLAGS,
    ENTROPY_CNG_PRIVATE_PROPERTIES,
    ENTROPY_CNG_PRIVATE_KEY,
)


def _clean_hex(value: str) -> str:
    value = "".join(value.split())
    if value.lower().startswith("0x"):
        value = value[2:]
    return value


def _safe_name(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_")
    return cleaned or "unnamed"


def write_file(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as output_file:
        output_file.write(data)


def write_text(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as output_file:
        output_file.write(text)


def load_masterkeys(values: list[str] | None) -> list[bytes]:
    """Load master keys from hexadecimal strings, binary files or hex files."""
    master_keys: list[bytes] = []
    for value in values or []:
        if os.path.exists(value):
            with open(value, "rb") as key_file:
                data = key_file.read()
            text = data.strip()
            is_hex = (
                len(text) >= 64
                and len(text) % 2 == 0
                and all(character in b"0123456789abcdefABCDEF" for character in text)
            )
            if is_hex:
                master_keys.append(bytes.fromhex(text.decode("ascii")))
            else:
                master_keys.append(data)
        else:
            try:
                master_keys.append(bytes.fromhex(_clean_hex(value)))
            except ValueError as error:
                raise ValueError(
                    f"{value} is neither a file nor a hexadecimal master key"
                ) from error
    return master_keys


def decrypt_with_keys(
    blob: bytes, master_keys: list[bytes], entropies=ALL_ENTROPIES
) -> bytes | None:
    for master_key in master_keys:
        cleartext = decrypt_dpapi_blob(blob, master_key, entropies=entropies)
        if cleartext is not None:
            return cleartext
    return None


def read_tokens(args: argparse.Namespace) -> tuple[list[bytes], str, str]:
    """Return (raw tokens, SID, account name)."""
    sid = args.sid or ""
    account = args.account or ""

    if args.hex:
        blob = bytes.fromhex(_clean_hex(args.hex))
        if not is_roaming_token(blob):
            raise ValueError("--hex does not contain a roaming token")
        return [blob], sid, account

    if not args.input:
        raise ValueError("Provide an LDIF file or use --hex")

    with open(args.input, "rb") as input_file:
        data = input_file.read()

    if is_roaming_token(data):
        return [data], sid, account

    attributes = read_ldif_attributes(args.input)
    if not sid:
        raw_sid = (attributes.get("objectsid") or [b""])[0]
        if raw_sid:
            sid = sid_to_string(raw_sid)
    if not account:
        raw_name = (attributes.get("samaccountname") or [b""])[0]
        if raw_name:
            account = raw_name.decode("utf-8", errors="replace")

    tokens: list[bytes] = []
    for attribute in (ATTRIBUTE_MASTER_KEYS, ATTRIBUTE_ACCOUNT_CREDENTIALS):
        tokens.extend(tokens_from_values(attributes.get(attribute.lower(), [])))
    return tokens, sid, account


def _public_numbers(certificate) -> tuple[int, int] | None:
    public_key = certificate.public_key()
    numbers = getattr(public_key, "public_numbers", None)
    if numbers is None:
        return None
    try:
        return numbers().n, numbers().e
    except AttributeError:
        return None


def _common_name(certificate) -> str:
    attributes = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if attributes:
        return str(attributes[0].value)
    return certificate.subject.rfc4514_string()


class AccountCredentials:
    """Collect the decrypted material while walking the tokens."""

    def __init__(self, output_dir: str) -> None:
        self.output_dir = output_dir
        self.profile_dir = os.path.join(output_dir, "profile")
        self.decrypted_dir = os.path.join(output_dir, "decrypted")
        self.keys: list[dict[str, Any]] = []
        self.certificates: list[dict[str, Any]] = []
        self.pfx_paths: list[tuple[str, str, str]] = []

    def profile_path(self, *parts: str) -> str:
        return os.path.join(self.profile_dir, *parts)

    def decrypted_path(self, *parts: str) -> str:
        return os.path.join(self.decrypted_dir, *parts)

    # ---------------------------------------------------------------- tokens
    def add_master_key(self, token, sid: str) -> None:
        path = self.profile_path("Protect", sid or "unknown", token.identifier)
        write_file(path, token.data)
        print(f"    %0 master key -> {path}")

    def add_capi_key(self, token, master_keys: list[bytes], sid: str) -> None:
        info = parse_capi_key_file(token.data)
        if not info:
            print("    [!] Could not parse the CAPI key container")
            return

        is_dsa = token.token_type == 2
        key_folder = "DSS" if is_dsa else "RSA"
        key_extension = "dsa" if is_dsa else "rsa2"

        print(f"    description: {info['description']}")
        cleartext = decrypt_with_keys(info["private_blob"], master_keys)
        if cleartext is None:
            print("    [!] Could not decrypt the CAPI private key")
            return

        identifier = _safe_name(token.identifier)
        profile = self.profile_path(
            "Crypto", key_folder, sid or "unknown", identifier
        )
        write_file(profile, token.data)
        write_file(
            self.decrypted_path("keys", f"{identifier}.{key_extension}"),
            cleartext,
        )

        export_flags = decrypt_with_keys(
            info["export_flags"],
            master_keys,
            entropies=(None, ENTROPY_CAPI_EXPORT_FLAGS),
        )
        if export_flags is not None:
            write_text(
                self.decrypted_path("keys", f"{identifier}.export-flags.txt"),
                export_flags.hex() + "\n",
            )
            print(f"    export flags: {export_flags.hex()}")

        if is_dsa:
            print(
                f"    DSA private key blob -> "
                f"decrypted/keys/{identifier}.{key_extension}"
            )
            return

        key = rsa2_to_key(cleartext)
        if key is None:
            print("    [!] Decrypted data is not a recognised RSA key")
            return
        pem = key_to_pem(key)
        write_file(self.decrypted_path("keys", f"{identifier}.pem"), pem)
        print(f"    {describe_key(key)} -> decrypted/keys/{identifier}.pem")
        self.keys.append(
            {
                "identifier": identifier,
                "key": key,
                "pem": pem,
                "kind": "CAPI",
                "description": info["description"],
            }
        )

    def add_cng_key(self, token, master_keys: list[bytes], sid: str) -> None:
        transport = parse_cng_transport(token.data)
        if not transport:
            print("    [!] Could not parse the MIB1 transport blob")
            return

        key_blob = parse_cng_key_blob(transport["private_key_blob"])
        if not key_blob:
            print("    [!] Could not parse the CNG key blob")
            return

        container = key_blob["container_name"] or transport["container_name"]
        identifier = _safe_name(token.identifier)
        profile = self.profile_path("Crypto", "Keys", identifier)
        write_file(profile, transport["private_key_blob"])

        properties = decrypt_with_keys(
            key_blob["private_properties"],
            master_keys,
            entropies=(None, ENTROPY_CNG_PRIVATE_PROPERTIES),
        )
        if properties is not None:
            write_file(
                self.decrypted_path("keys", f"{identifier}.properties"), properties
            )
            print(
                f"    private properties: {len(properties)} bytes "
                f"-> decrypted/keys/{identifier}.properties"
            )

        cleartext = decrypt_with_keys(
            key_blob["private_key"],
            master_keys,
            entropies=(None, ENTROPY_CNG_PRIVATE_KEY),
        )
        if cleartext is None:
            print("    [!] Could not decrypt the CNG private key")
            return
        write_file(self.decrypted_path("keys", f"{identifier}.cng"), cleartext)

        for master_key in transport["embedded_masterkeys"]:
            embedded_path = self.profile_path(
                "Protect", sid or "unknown", master_key["guid"]
            )
            write_file(embedded_path, master_key["data"])
            print(f"    embedded master key {master_key['guid']} -> {embedded_path}")

        key = rsa2_to_key(cleartext)
        if key is None:
            print("    [!] Decrypted data is not a recognised RSA key")
            return
        pem = key_to_pem(key)
        write_file(self.decrypted_path("keys", f"{identifier}.pem"), pem)
        print(
            f"    container: {container}  {describe_key(key)} "
            f"-> decrypted/keys/{identifier}.pem"
        )
        self.keys.append(
            {
                "identifier": identifier,
                "key": key,
                "pem": pem,
                "kind": "CNG",
                "description": container,
            }
        )

    def add_certificate(self, token) -> None:
        info = parse_certificate_record(token.data)
        if not info:
            print("    [!] Could not parse the certificate record")
            return
        certificate = info["certificate"]
        thumbprint = info["thumbprint"]
        identifier = _safe_name(token.identifier)
        profile = self.profile_path(
            "SystemCertificates", "My", "Certificates", identifier
        )
        write_file(profile, token.data)
        write_file(self.decrypted_path("certificates", f"{thumbprint}.der"), info["der"])
        write_file(
            self.decrypted_path("certificates", f"{thumbprint}.pem"),
            certificate_to_pem(certificate),
        )
        print(f"    {describe_certificate(certificate)}")
        print(f"    certificate -> decrypted/certificates/{thumbprint}.pem")
        self.certificates.append(
            {
                "certificate": certificate,
                "thumbprint": thumbprint,
                "der": info["der"],
                "identifier": identifier,
                "friendly_name": info["friendly_name"],
            }
        )

    def add_certificate_request(self, token) -> None:
        info = parse_certificate_request_record(token.data)
        if not info:
            print("    [!] Could not parse the certificate request record")
            return
        identifier = _safe_name(token.identifier)
        profile = self.profile_path(
            "SystemCertificates", "Request", "Certificates", identifier
        )
        write_file(profile, token.data)
        write_file(
            self.decrypted_path("requests", f"{identifier}.csr"), info["der"]
        )
        print(f"    request -> decrypted/requests/{identifier}.csr")

    def add_credential(self, token, master_keys: list[bytes]) -> None:
        identifier = _safe_name(token.identifier)
        try:
            cleartext = decrypt_with_keys(token.data, master_keys)
        except Exception:
            cleartext = None
        if cleartext is None:
            # A saved credential is stored as a CredentialFile wrapper whose
            # Data field holds the DPAPI blob.
            try:
                from impacket.dpapi import CredentialFile

                credential_file = CredentialFile(token.data)
                cleartext = decrypt_with_keys(
                    credential_file["Data"], master_keys
                )
            except Exception:
                cleartext = None
        if cleartext is None:
            print("    [!] Could not decrypt the saved credential")
            return
        write_file(self.decrypted_path("credentials", f"{identifier}.bin"), cleartext)

        lines = [f"identifier: {token.identifier}", f"modified: {token.modified_time}"]
        try:
            from impacket.dpapi import CREDENTIAL_BLOB

            credential = CREDENTIAL_BLOB(cleartext)

            def decode(field: str) -> str:
                value = credential[field]
                if isinstance(value, bytes):
                    return value.decode("utf-16le", errors="replace").strip("\x00")
                return str(value)

            lines.extend(
                [
                    f"target: {decode('Target')}",
                    f"username: {decode('Username')}",
                    f"description: {decode('Description')}",
                    f"type: {credential['Type']}",
                ]
            )
            remaining = credential["Remaining"]
            if remaining:
                text = remaining.decode("utf-16le", errors="replace")
                printable = "".join(
                    character if character.isprintable() else "."
                    for character in text
                )
                lines.append(f"secret: {printable.strip('.')}")
        except Exception:
            lines.append("raw: " + cleartext.hex())

        write_text(
            self.decrypted_path("credentials", f"{identifier}.txt"),
            "\n".join(lines) + "\n",
        )
        print(f"    credential -> decrypted/credentials/{identifier}.txt")

    def add_unknown(self, token) -> None:
        identifier = _safe_name(token.identifier)
        path = self.decrypted_path("unknown", f"type{token.token_type}_{identifier}.bin")
        write_file(path, token.data)
        print(f"    raw token -> {path}")

    # ------------------------------------------------------------------ pairs
    def build_pfx_files(self, password: str) -> None:
        paired_thumbprints: set[str] = set()
        for key_info in self.keys:
            public_numbers = (key_info["key"].n, key_info["key"].e)
            all_matches = [
                certificate_info
                for certificate_info in self.certificates
                if _public_numbers(certificate_info["certificate"]) == public_numbers
            ]
            if not all_matches:
                print(
                    f"[!] No certificate matches the {key_info['kind']} key "
                    f"{key_info['identifier']}"
                )
                continue
            matches = [
                certificate_info
                for certificate_info in all_matches
                if certificate_info["thumbprint"] not in paired_thumbprints
            ]
            if not matches:
                # The same key is stored twice, for example as CAPI and CNG.
                continue
            for certificate_info in matches:
                certificate = certificate_info["certificate"]
                name = _safe_name(
                    certificate_info["friendly_name"]
                    or _common_name(certificate)
                    or certificate_info["thumbprint"]
                )
                pfx_name = f"{name}.pfx"
                path = self.decrypted_path("pfx", pfx_name)
                pfx = build_pfx(key_info["pem"], certificate, password)
                write_file(path, pfx)
                paired_thumbprints.add(certificate_info["thumbprint"])
                self.pfx_paths.append((path, _common_name(certificate), password))
                print(
                    f"[+] PFX {path}  password={password!r}  "
                    f"subject={_common_name(certificate)}"
                )

    def summary(self, sid: str, account: str) -> None:
        lines = [
            f"account: {account or '<unknown>'}",
            f"sid: {sid or '<unknown>'}",
            f"keys: {len(self.keys)}",
            f"certificates: {len(self.certificates)}",
            f"pfx: {len(self.pfx_paths)}",
        ]
        for path, subject, password in self.pfx_paths:
            lines.append(f"pfx_file: {path}")
            lines.append(f"pfx_subject: {subject}")
            lines.append(f"pfx_password: {password}")
        write_text(os.path.join(self.output_dir, "summary.txt"), "\n".join(lines) + "\n")


def process(args: argparse.Namespace) -> int:
    tokens, sid, account = read_tokens(args)
    if not tokens:
        print("Error: no roaming token found", file=sys.stderr)
        return 1

    master_keys = load_masterkeys(args.masterkey)
    if not master_keys:
        print(
            "[!] No master key supplied.  Only the raw profile tree will be "
            "written.  Use --masterkey with the hex value from "
            "extract_masterkey.py."
        )

    output = AccountCredentials(args.output_dir)
    print(f"[*] Account: {account or '<unknown>'}  SID: {sid or '<unknown>'}")
    print(f"[*] Tokens : {len(tokens)}  Master keys: {len(master_keys)}")

    parsed_tokens = []
    for index, blob in enumerate(tokens):
        try:
            token = parse_roaming_token(blob)
        except ValueError as error:
            print(f"[!] Skipping token {index}: {error}")
            continue
        parsed_tokens.append(token)

    for token in parsed_tokens:
        print(
            f"\n[*] %{token.token_type} {token.identifier}  "
            f"{token.type_name}  {token.data_size} bytes"
        )
        try:
            if token.token_type == 0:
                output.add_master_key(token, sid)
            elif token.token_type == 1:
                output.add_capi_key(token, master_keys, sid)
            elif token.token_type == 2:
                output.add_capi_key(token, master_keys, sid)
            elif token.token_type == 3:
                output.add_certificate(token)
            elif token.token_type == 4:
                output.add_certificate_request(token)
            elif token.token_type == 5:
                output.add_credential(token, master_keys)
            elif token.token_type == 7:
                output.add_certificate(token)
            elif token.token_type == 8:
                output.add_certificate_request(token)
            elif token.token_type == 9:
                output.add_cng_key(token, master_keys, sid)
            else:
                output.add_unknown(token)
        except Exception as error:  # noqa: BLE001 - keep going on bad tokens
            print(f"    [!] Failed to process the token: {error}")

    if output.keys and output.certificates:
        output.build_pfx_files(args.pfx_password)

    output.summary(sid, account)
    print(f"\n[+] Profile tree : {output.profile_dir}")
    print(f"[+] Decrypted    : {output.decrypted_dir}")

    for path, subject, password in output.pfx_paths:
        print(f"    PFX subject {subject} password {password!r}")

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Decrypt Credential Roaming tokens and rebuild the account profile "
            "tree, private keys, certificates and PFX files"
        )
    )
    parser.add_argument(
        "input",
        nargs="?",
        help="LDIF file written by read_credentials_attribute.py or token file",
    )
    parser.add_argument("--hex", help="Roaming token given as a hexadecimal string")
    parser.add_argument("--sid", help="SID of the account")
    parser.add_argument("--account", help="Account name used for the output tree")
    parser.add_argument(
        "--masterkey",
        action="append",
        help=(
            "DPAPI master key in hexadecimal or a file (repeat for several "
            "keys)"
        ),
    )
    parser.add_argument(
        "--output-dir",
        default="roaming-output",
        help="Directory for the reconstructed profile (default roaming-output)",
    )
    parser.add_argument(
        "--pfx-password",
        default="",
        help="Password for the generated PFX files (default empty)",
    )
    args = parser.parse_args()

    try:
        return process(args)
    except Exception as error:  # noqa: BLE001 - command line tool
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
