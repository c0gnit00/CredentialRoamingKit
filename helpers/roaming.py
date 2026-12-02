#!/usr/bin/env python3
"""Pure Python helpers for Windows Credential Roaming data.

This module only uses the standard library so that it can also be used to
inspect roaming tokens without installing the decryption dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, Iterator

ATTRIBUTE_MASTER_KEYS = "msPKIDPAPIMasterKeys"
ATTRIBUTE_ACCOUNT_CREDENTIALS = "msPKIAccountCredentials"
ATTRIBUTE_TIMESTAMP = "msPKIRoamingTimeStamp"
ROAMING_ATTRIBUTES = (
    ATTRIBUTE_MASTER_KEYS,
    ATTRIBUTE_ACCOUNT_CREDENTIALS,
    ATTRIBUTE_TIMESTAMP,
)

TOKEN_TYPE_NAMES = {
    0: "DPAPI master key",
    1: "CAPI RSA private key",
    2: "CAPI DSA private key",
    3: "CAPI certificate",
    4: "CAPI certificate request",
    5: "Saved credential (username and password)",
    6: "Unknown type 6",
    7: "CNG certificate",
    8: "CNG certificate request",
    9: "CNG private key",
}

TOKEN_TYPE_FOLDERS = {
    0: r"Protect\{sid}",
    1: r"Crypto\RSA\{sid}",
    2: r"Crypto\DSS\{sid}",
    3: r"SystemCertificates\My\Certificates",
    4: r"SystemCertificates\Request\Certificates",
    5: None,
    6: None,
    7: r"SystemCertificates\My\Certificates",
    8: r"SystemCertificates\Request\Certificates",
    9: r"Crypto\Keys",
}

TOKEN_FLAG_NAMES = {
    0x0001: "Tombstone",
    0x0002: "Unreadable",
    0x0004: "Unwritable",
    0x0008: "Unroamable",
    0x0010: "KnownType",
    0x0020: "EncryptionKey",
}

HEADER_SIZE = 132
IDENTIFIER_OFFSET = 3
IDENTIFIER_SIZE = 93
FILETIME_OFFSET = 96
FLAGS_OFFSET = 104
PROVIDER_DATA_SIZE_OFFSET = 106
SHA1_OFFSET = 108
SHA1_SIZE = 20
DATA_SIZE_OFFSET = 128
DATA_OFFSET = 132


def clean_hexadecimal(text: str) -> str:
    """Remove whitespace and an optional 0x prefix from a hexadecimal string."""
    cleaned = "".join(text.split())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    return cleaned


def parse_hex_blob(text: str) -> bytes:
    """Convert a hexadecimal roaming token to bytes."""
    cleaned = clean_hexadecimal(text)
    if len(cleaned) % 2 != 0:
        raise ValueError("The hexadecimal string has an odd number of characters")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as error:
        raise ValueError(f"The value is not valid hexadecimal: {error}") from error


def dn_with_binary_to_bytes(value: bytes | str) -> bytes:
    """Return the binary part of a DN-With-Binary attribute value.

    Active Directory returns these values in the text form
    ``B:<character count>:<hexadecimal bytes>:<distinguished name>``.
    """
    if isinstance(value, (bytes, bytearray)):
        text = value.decode("utf-8", errors="replace")
    else:
        text = value

    text = text.strip()
    if not text.startswith("B:"):
        # Some tools hand back the raw bytes already.
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        raise ValueError("The value does not use the DN-With-Binary B: syntax")

    parts = text.split(":", 3)
    if len(parts) != 4:
        raise ValueError("The value is not a complete DN-With-Binary entry")
    return bytes.fromhex(parts[2])


def split_dn_with_binary_values(value: bytes | str) -> list[bytes]:
    """Split a value that contains several semicolon separated tokens."""
    if isinstance(value, (bytes, bytearray)):
        text = value.decode("utf-8", errors="replace")
    else:
        text = value

    entries = [entry for entry in text.split(";") if entry.strip()]
    return [dn_with_binary_to_bytes(entry) for entry in entries]


@dataclass
class RoamingToken:
    """Fields of a single Windows Credential Roaming token."""

    token_type: int
    identifier: str
    modified_time: datetime
    flags: int
    provider_data_size: int
    sha1: bytes
    data_size: int
    data: bytes
    provider_data: bytes
    sha1_matches: bool

    @property
    def type_name(self) -> str:
        return TOKEN_TYPE_NAMES.get(self.token_type, "Unknown token type")

    @property
    def flag_names(self) -> list[str]:
        names = [
            name for bit, name in TOKEN_FLAG_NAMES.items() if self.flags & bit
        ]
        return names or ["None"]

    @property
    def profile_folder(self) -> str | None:
        return TOKEN_TYPE_FOLDERS.get(self.token_type)


def filetime_to_datetime(filetime: int) -> datetime:
    windows_epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    return windows_epoch + timedelta(microseconds=filetime // 10)


def parse_roaming_token(blob: bytes) -> RoamingToken:
    """Parse the 132-byte header and payload of a roaming token."""
    if len(blob) < HEADER_SIZE:
        raise ValueError(f"Token is shorter than the {HEADER_SIZE}-byte header")

    if blob[0:1] != b"%":
        raise ValueError("Token does not start with the percent character")

    if blob[2:3] != b"\\":
        raise ValueError("Token does not contain the backslash at offset 2")

    token_type = int(chr(blob[1]))

    raw_identifier = blob[IDENTIFIER_OFFSET : IDENTIFIER_OFFSET + IDENTIFIER_SIZE]
    identifier = raw_identifier.split(b"\x00", 1)[0].decode(
        "ascii", errors="replace"
    )

    filetime = struct.unpack_from("<q", blob, FILETIME_OFFSET)[0]
    modified_time = filetime_to_datetime(filetime)

    flags, provider_data_size = struct.unpack_from("<hh", blob, FLAGS_OFFSET)
    sha1 = blob[SHA1_OFFSET : SHA1_OFFSET + SHA1_SIZE]
    data_size = struct.unpack_from("<i", blob, DATA_SIZE_OFFSET)[0]

    data_end = DATA_OFFSET + data_size
    if data_end > len(blob):
        raise ValueError(
            f"Data size {data_size} exceeds the remaining token length "
            f"{len(blob) - DATA_OFFSET}"
        )
    data = blob[DATA_OFFSET:data_end]

    provider_data_end = data_end + provider_data_size
    if provider_data_end > len(blob):
        raise ValueError(
            f"Provider data size {provider_data_size} exceeds the remaining "
            f"token length {len(blob) - data_end}"
        )
    provider_data = blob[data_end:provider_data_end]

    return RoamingToken(
        token_type=token_type,
        identifier=identifier,
        modified_time=modified_time,
        flags=flags,
        provider_data_size=provider_data_size,
        sha1=sha1,
        data_size=data_size,
        data=data,
        provider_data=provider_data,
        sha1_matches=hashlib.sha1(data).digest() == sha1,
    )


def is_roaming_token(blob: bytes) -> bool:
    """Cheap check that a binary value looks like a roaming token."""
    return (
        len(blob) >= HEADER_SIZE
        and blob[0:1] == b"%"
        and blob[1:2].isdigit()
        and blob[2:3] == b"\\"
    )


def sid_to_string(raw_sid: bytes) -> str:
    """Convert the binary security identifier of objectSid to S-R-I-S form."""
    if len(raw_sid) < 8:
        raise ValueError("Security identifier is too short")
    revision = raw_sid[0]
    sub_authority_count = raw_sid[1]
    authority = int.from_bytes(raw_sid[2:8], "big")
    expected_length = 8 + 4 * sub_authority_count
    if len(raw_sid) < expected_length:
        raise ValueError("Security identifier is truncated")
    sub_authorities = [
        int.from_bytes(raw_sid[8 + 4 * index : 12 + 4 * index], "little")
        for index in range(sub_authority_count)
    ]
    parts = [str(revision), str(authority)]
    parts.extend(str(value) for value in sub_authorities)
    return "S-" + "-".join(parts)


def _unfold_ldif_lines(lines: Iterable[str]) -> Iterator[str]:
    """Join LDIF continuation lines (they start with a single space)."""
    current: str | None = None
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if line.startswith(" ") and current is not None:
            current += line[1:]
            continue
        if current is not None:
            yield current
        current = line
    if current is not None:
        yield current


def read_ldif_attributes(path: str) -> dict[str, list[bytes]]:
    """Read every attribute of an LDIF file as raw bytes.

    Attribute names are lower cased.  Base64 values are decoded and plain
    values are returned as their UTF-8 bytes.
    """
    values: dict[str, list[bytes]] = {}

    with open(path, "r", encoding="utf-8", errors="replace") as ldif_file:
        for line in _unfold_ldif_lines(ldif_file):
            if not line or line.startswith("#"):
                continue
            if ": " not in line and not line.endswith("::"):
                continue

            attribute, _, raw_value = line.partition(":")
            attribute = attribute.strip().lower()
            if attribute == "dn":
                continue

            if raw_value.startswith(":"):
                encoded = raw_value[1:].strip()
                try:
                    value = base64.b64decode(encoded)
                except ValueError:
                    continue
            else:
                value = raw_value.strip().encode("utf-8")

            if not value:
                continue
            values.setdefault(attribute, []).append(value)

    return values


def tokens_from_values(values: Iterable[bytes]) -> list[bytes]:
    """Turn attribute values into raw roaming tokens.

    Values can be raw tokens, one DN-With-Binary ``B:`` string, or several
    semicolon separated ``B:`` strings.
    """
    tokens: list[bytes] = []

    for value in values:
        if is_roaming_token(value):
            tokens.append(value)
            continue

        if isinstance(value, (bytes, bytearray)):
            text = bytes(value).decode("utf-8", errors="replace")
        else:
            text = value

        for entry in text.split(";"):
            entry = entry.strip()
            if not entry.startswith("B:"):
                continue
            try:
                tokens.append(dn_with_binary_to_bytes(entry))
            except ValueError:
                continue

    return tokens


def read_roaming_file(path: str) -> dict[str, list[bytes]]:
    """Read an LDIF file produced by ldapsearch or by this kit.

    Returns a mapping of attribute name to a list of binary values with the
    DN-With-Binary ``B:`` wrapper already removed.
    """
    raw_attributes = read_ldif_attributes(path)
    values: dict[str, list[bytes]] = {}

    for attribute in (
        ATTRIBUTE_MASTER_KEYS,
        ATTRIBUTE_ACCOUNT_CREDENTIALS,
    ):
        raw_values = raw_attributes.get(attribute.lower(), [])
        if raw_values:
            values[attribute] = tokens_from_values(raw_values)

    timestamps = raw_attributes.get(ATTRIBUTE_TIMESTAMP.lower(), [])
    if timestamps:
        values[ATTRIBUTE_TIMESTAMP] = timestamps

    return values


def _wrap_base64(value: bytes, width: int = 76) -> list[str]:
    encoded = base64.b64encode(value).decode("ascii")
    return [encoded[index : index + width] for index in range(0, len(encoded), width)]


def write_roaming_file(
    path: str,
    distinguished_name: str,
    attributes: dict[str, list[bytes]],
) -> None:
    """Write roaming attributes as an LDIF file with base64 values."""
    lines = ["# Credential Roaming attribute dump", f"dn: {distinguished_name}"]
    for attribute, values in attributes.items():
        for value in values:
            wrapped = _wrap_base64(value)
            lines.append(f"{attribute}:: {wrapped[0]}")
            for continuation in wrapped[1:]:
                lines.append(f" {continuation}")
    lines.append("")
    with open(path, "w", encoding="utf-8") as ldif_file:
        ldif_file.write("\n".join(lines))


def summarize_token(token: RoamingToken) -> str:
    """Return a one line human readable description of a token."""
    sha1_state = "ok" if token.sha1_matches else "MISMATCH"
    return (
        f"%{token.token_type}  {token.identifier}  {token.type_name}  "
        f"{token.data_size} bytes  sha1 {sha1_state}"
    )
