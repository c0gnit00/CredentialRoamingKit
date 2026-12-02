#!/usr/bin/env python3
"""DPAPI and key container helpers used by the Credential Roaming Kit.

The functions here depend on impacket, dploot and pycryptodome.  They are kept
separate from ``roaming.py`` so that token inspection still works in a minimal
Python environment.
"""

from __future__ import annotations

import struct
import uuid
from math import lcm
from typing import Iterable, Sequence

from Cryptodome.Cipher import PKCS1_v1_5
from Cryptodome.Hash import HMAC, SHA1
from Cryptodome.PublicKey import RSA
from Cryptodome.Util.Padding import unpad

from dploot.lib.crypto import (
    PRIVATE_KEY_RSA,
    PVKFile,
    PVKFile_SIG,
    PVKHeader,
    deriveKeysFromUser,
    deriveKeysFromUserkey,
    pvkblob_to_pkcs1,
)
from impacket.dpapi import (
    ALGORITHMS_DATA,
    DPAPI_BLOB,
    DPAPI_DOMAIN_RSA_MASTER_KEY,
    DomainKey,
    MasterKey,
    MasterKeyFile,
    PRIVATE_KEY_BLOB,
    PVK_FILE_HDR,
    privatekeyblob_to_pkcs1,
)

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12

# Entropy values used by Windows when protecting CNG keys and CAPI export
# flags.  mimikatz passes them with their terminating NUL character, because
# the C code uses sizeof() on a string literal.
ENTROPY_CNG_PRIVATE_PROPERTIES = b"6jnkd5J3ZdQDtrsu"
ENTROPY_CNG_PRIVATE_KEY = b"xT5rZW5qVVbrvpuA"
ENTROPY_CAPI_EXPORT_FLAGS = b"Hj1diQ6kpUx7VC4m"

CNG_TRANSPORT_MAGIC = b"MIB1"
CNG_KEY_HEADER_SIZE = 44
CNG_TRANSPORT_HEADER_SIZE = 68


def _entropy_variants(entropy: bytes | None) -> Iterable[bytes | None]:
    if entropy is None:
        yield None
        return
    yield entropy
    yield entropy + b"\x00"


def _session_key_mimikatz(
    key_hash: bytes, salt: bytes, entropy: bytes | None, hash_module
) -> bytes:
    """Reproduce mimikatz' SHA1 session key derivation, entropy included."""
    block_size = hash_module.block_size
    padded = key_hash.ljust(block_size, b"\x00")
    inner_pad = bytes(byte ^ 0x36 for byte in padded)
    outer_pad = bytes(byte ^ 0x5C for byte in padded)
    inner = hash_module.new(inner_pad)
    inner.update(salt)
    outer = hash_module.new(outer_pad)
    outer.update(inner.digest())
    if entropy:
        outer.update(entropy)
    return outer.digest()


def _session_key_standard(
    key_hash: bytes, salt: bytes, entropy: bytes | None, hash_module
) -> bytes:
    session_key = HMAC.new(key_hash, salt, hash_module)
    if entropy:
        session_key.update(entropy)
    return session_key.digest()


def _signature_matches(
    blob: DPAPI_BLOB,
    key_hash: bytes,
    entropy: bytes | None,
    hash_module,
) -> bool:
    """Verify the DPAPI signature after decryption."""
    if blob["SignLen"] == 0:
        return True

    data_end = len(blob.rawData) - len(blob["Sign"]) - 4
    to_sign = blob.rawData[20:data_end]

    block_size = hash_module.block_size
    padded = key_hash.ljust(block_size, b"\x00")
    inner_pad = bytes(byte ^ 0x36 for byte in padded)
    outer_pad = bytes(byte ^ 0x5C for byte in padded)

    inner = hash_module.new(inner_pad)
    inner.update(blob["HMac"])
    outer = hash_module.new(outer_pad)
    outer.update(inner.digest())
    if entropy:
        outer.update(entropy)
    outer.update(to_sign)

    standard = HMAC.new(key_hash, blob["HMac"], hash_module)
    if entropy:
        standard.update(entropy)
    standard.update(to_sign)

    return blob["Sign"] in (outer.digest(), standard.digest())


def decrypt_dpapi_blob(
    blob_bytes: bytes,
    masterkey: bytes,
    entropies: Sequence[bytes | None] = (None,),
) -> bytes | None:
    """Decrypt a DPAPI blob with a 64 byte DPAPI master key.

    The cipher and hash algorithm are taken from the blob, so 3DES/SHA1 and
    AES/SHA512 blobs are both supported.  Both the standard and the mimikatz
    flavoured session key derivations are attempted because Windows used both
    constructions over time.
    """
    blob = DPAPI_BLOB(blob_bytes)
    key_hash = SHA1.new(masterkey).digest()
    hash_module = ALGORITHMS_DATA[blob["HashAlgo"]][1]
    crypto = ALGORITHMS_DATA[blob["CryptAlgo"]]

    for entropy in entropies:
        for entropy_variant in _entropy_variants(entropy):
            for derive in (_session_key_standard, _session_key_mimikatz):
                session_key = derive(
                    key_hash, blob["Salt"], entropy_variant, hash_module
                )
                derived_key = blob.deriveKey(session_key)
                cipher = crypto[1].new(
                    derived_key[: crypto[0]],
                    mode=crypto[2],
                    iv=b"\x00" * crypto[3],
                )
                try:
                    cleartext = unpad(
                        cipher.decrypt(blob["Data"]),
                        crypto[1].block_size,
                    )
                except (ValueError, TypeError):
                    continue
                if _signature_matches(
                    blob, key_hash, entropy_variant, hash_module
                ):
                    return cleartext
    return None


def _load_masterkey_sections(masterkey_blob: bytes) -> dict[str, bytes | None]:
    header = MasterKeyFile(masterkey_blob)
    data = masterkey_blob[len(header) :]

    sections: dict[str, bytes | None] = {
        "header": masterkey_blob[: len(header)],
        "masterkey": None,
        "backupkey": None,
        "credhist": None,
        "domainkey": None,
        "guid": header["Guid"].decode("utf-16le", errors="replace").strip("\x00"),
    }

    if header["MasterKeyLen"] > 0:
        sections["masterkey"] = data[: header["MasterKeyLen"]]
        data = data[header["MasterKeyLen"] :]
    if header["BackupKeyLen"] > 0:
        sections["backupkey"] = data[: header["BackupKeyLen"]]
        data = data[header["BackupKeyLen"] :]
    if header["CredHistLen"] > 0:
        sections["credhist"] = data[: header["CredHistLen"]]
        data = data[header["CredHistLen"] :]
    if header["DomainKeyLen"] > 0:
        sections["domainkey"] = data[: header["DomainKeyLen"]]

    return sections


def _try_masterkey_keys(
    sections: dict[str, bytes | None], keys: Iterable[bytes]
) -> bytes | None:
    for section_name in ("masterkey", "backupkey"):
        section = sections.get(section_name)
        if not section:
            continue
        master_key = MasterKey(section)
        for key in keys:
            decrypted = master_key.decrypt(key)
            if decrypted:
                return decrypted
    return None


def decrypt_masterkey(
    masterkey_blob: bytes,
    sid: str,
    password: str | None = None,
    nthash: str | None = None,
    user_sha1: str | None = None,
    domain_backup_key_path: str | None = None,
) -> bytes | None:
    """Decrypt a DPAPI master key file with the available credential."""
    sections = _load_masterkey_sections(masterkey_blob)

    if password:
        keys = deriveKeysFromUser(sid, password)
        decrypted = _try_masterkey_keys(sections, (keys[2], keys[1], keys[0]))
        if decrypted:
            return decrypted

    if nthash:
        try:
            nthash_bytes = bytes.fromhex(nthash.strip())
        except ValueError:
            nthash_bytes = nthash.encode("utf-8")
        keys = [
            key
            for key in deriveKeysFromUserkey(sid, nthash_bytes)
            if key
        ]
        decrypted = _try_masterkey_keys(sections, keys)
        if decrypted:
            return decrypted

    if user_sha1:
        try:
            password_digest = bytes.fromhex(user_sha1)
        except ValueError:
            return None
        sid_bytes = (sid + "\x00").encode("utf-16le")
        key = HMAC.new(password_digest, sid_bytes, SHA1).digest()
        decrypted = _try_masterkey_keys(sections, (key,))
        if decrypted:
            return decrypted

    if domain_backup_key_path:
        domain_section = sections.get("domainkey")
        if not domain_section:
            return None
        domain_key = DomainKey(domain_section)
        private_key = _load_domain_backup_key(domain_backup_key_path)
        if private_key is None:
            return None
        cipher = PKCS1_v1_5.new(private_key)
        decrypted = cipher.decrypt(domain_key["SecretData"][::-1], None)
        if not decrypted:
            return None
        domain_master_key = DPAPI_DOMAIN_RSA_MASTER_KEY(decrypted)
        return domain_master_key["buffer"][: domain_master_key["cbMasterKey"]]

    return None


def _load_domain_backup_key(path: str) -> RSA.RsaKey | None:
    """Load an RSA private key from a .pvk or raw private key blob."""
    with open(path, "rb") as key_file:
        data = key_file.read()

    candidates = [data]
    header_length = len(PVK_FILE_HDR())
    if len(data) > header_length:
        candidates.append(data[header_length:])

    for candidate in candidates:
        try:
            key_blob = PRIVATE_KEY_BLOB(candidate)
            return privatekeyblob_to_pkcs1(key_blob)
        except Exception:
            continue

    try:
        return RSA.import_key(data)
    except Exception:
        return None


def build_dpapimk_hashes(
    masterkey_blob: bytes, sid: str, username: str = ""
) -> list[str]:
    """Build john the Ripper $DPAPImk$ lines for a master key file."""
    sections = _load_masterkey_sections(masterkey_blob)
    masterkey_section = sections.get("masterkey")
    if not masterkey_section:
        return []

    master_key = MasterKey(masterkey_section)
    salt = master_key["Salt"].hex()
    iterations = master_key["MasterKeyIterationCount"]
    encrypted = master_key["data"].hex()

    if master_key["CryptAlgo"] == 0x6603:
        version = 1
        cipher = "des3"
        hash_algo = "sha1"
    else:
        version = 2
        cipher = "aes256"
        hash_algo = "sha512"

    prefix = f"{username}:" if username else ""
    hashes = []
    for context in (3, 2, 1):
        hashes.append(
            f"{prefix}$DPAPImk${version}*{context}*{sid}*{cipher}*{hash_algo}"
            f"*{iterations}*{salt}*{len(encrypted)}*{encrypted}"
        )
    return hashes


def parse_capi_key_file(data: bytes) -> dict | None:
    """Parse a CAPI private key file (the payload of a %1 or %2 token)."""
    try:
        header = PVKHeader(data)
    except Exception:
        return None

    if len(header["Remaining"]) == 0:
        return None

    try:
        if header["SigHeadLen"] > 0:
            parsed = PVKFile_SIG(data)
        else:
            parsed = PVKFile(data)
    except Exception:
        return None

    description = parsed["Description"]
    if isinstance(description, bytes):
        description = description.split(b"\x00", 1)[0].decode(
            "latin-1", errors="replace"
        )

    try:
        private_blob = parsed["Blob"].rawData
    except Exception:
        private_blob = b""

    export_flags = b""
    try:
        if len(parsed["ExportFlag"]):
            export_flags = parsed["ExportFlag"].rawData
    except Exception:
        export_flags = b""

    return {
        "version": parsed["Version"],
        "description": description,
        "public_key": parsed["PublicKey"],
        "private_blob": private_blob,
        "export_flags": export_flags,
    }


def _rsa_from_bcrypt_blob(cleartext: bytes) -> RSA.RsaKey | None:
    """Parse the BCRYPT_RSAFULLPRIVATE_BLOB layout used by CNG keys."""
    if len(cleartext) < 24 or cleartext[:4] != b"RSA2":
        return None

    (
        magic,
        bit_length,
        public_exponent_length,
        modulus_length,
        prime1_length,
        prime2_length,
    ) = struct.unpack_from("<6I", cleartext, 0)

    offset = 24
    required = (
        offset
        + public_exponent_length
        + modulus_length
        + prime1_length
        + prime2_length
    )
    if required > len(cleartext):
        return None

    public_exponent = int.from_bytes(
        cleartext[offset : offset + public_exponent_length], "big"
    )
    offset += public_exponent_length
    modulus = int.from_bytes(cleartext[offset : offset + modulus_length], "big")
    offset += modulus_length
    prime1 = int.from_bytes(cleartext[offset : offset + prime1_length], "big")
    offset += prime1_length
    prime2 = int.from_bytes(cleartext[offset : offset + prime2_length], "big")

    if modulus != prime1 * prime2 or not public_exponent:
        return None

    private_exponent = pow(
        public_exponent, -1, lcm(prime1 - 1, prime2 - 1)
    )
    try:
        return RSA.construct(
            (modulus, public_exponent, private_exponent, prime1, prime2)
        )
    except ValueError:
        return None


def rsa2_to_key(cleartext: bytes) -> RSA.RsaKey | None:
    """Convert decrypted CAPI or CNG private key material to an RSA key."""
    try:
        return pvkblob_to_pkcs1(PRIVATE_KEY_RSA(cleartext))
    except Exception:
        pass

    key = _rsa_from_bcrypt_blob(cleartext)
    if key is not None:
        return key

    try:
        return RSA.import_key(cleartext)
    except Exception:
        return None


def key_to_pem(key: RSA.RsaKey) -> bytes:
    return key.export_key(format="PEM")


def parse_cng_transport(data: bytes) -> dict | None:
    """Parse the MIB1 transport blob stored for a %9 CNG key token."""
    if len(data) < CNG_TRANSPORT_HEADER_SIZE:
        return None

    if data[:4] != CNG_TRANSPORT_MAGIC:
        return None

    header = struct.unpack_from("<16I", data, 4)
    container_name_length = header[0]
    file_name_length = header[1]
    private_key_length = header[2]
    legacy_file_name_length = header[3]
    legacy_private_key_length = header[4]
    masterkey_lengths = header[5:13]

    offset = CNG_TRANSPORT_HEADER_SIZE
    container_name = ""
    if container_name_length:
        raw_name = data[offset : offset + container_name_length * 2]
        container_name = raw_name.decode("utf-16le", errors="replace")
        offset += container_name_length * 2
    offset += file_name_length

    private_key_blob = data[offset : offset + private_key_length]
    offset += private_key_length
    offset += legacy_file_name_length
    offset += legacy_private_key_length

    embedded_masterkeys = []
    for length in masterkey_lengths:
        if not length:
            continue
        guid = data[offset : offset + 16]
        offset += 16
        masterkey_data = data[offset : offset + length]
        offset += length
        embedded_masterkeys.append(
            {
                "guid": str(uuid.UUID(bytes_le=guid)).lower(),
                "data": masterkey_data,
            }
        )

    return {
        "container_name": container_name,
        "private_key_blob": private_key_blob,
        "embedded_masterkeys": embedded_masterkeys,
    }


def parse_cng_key_blob(data: bytes) -> dict | None:
    """Parse the CNG key structure inside a MIB1 transport blob."""
    if len(data) < CNG_KEY_HEADER_SIZE:
        return None

    values = struct.unpack_from("<7I", data, 0)
    name_length = values[2]
    public_properties_length = values[4]
    private_properties_length = values[5]
    private_key_length = values[6]

    offset = CNG_KEY_HEADER_SIZE
    container_name = data[offset : offset + name_length].decode(
        "utf-16le", errors="replace"
    )
    offset += name_length
    offset += public_properties_length

    private_properties = data[offset : offset + private_properties_length]
    offset += private_properties_length
    private_key = data[offset : offset + private_key_length]

    return {
        "container_name": container_name,
        "private_properties": private_properties,
        "private_key": private_key,
    }


def find_der_blob(data: bytes, loader) -> tuple[bytes, int] | None:
    """Find an ASN.1 DER structure at the end of a certificate record."""
    candidates = []
    for index in range(len(data) - 2):
        if data[index] != 0x30:
            continue
        if data[index + 1] == 0x82 and index + 4 <= len(data):
            header_length = 4
            length = int.from_bytes(data[index + 2 : index + 4], "big")
        elif data[index + 1] == 0x81 and index + 3 <= len(data):
            header_length = 3
            length = data[index + 2]
        else:
            continue
        end = index + header_length + length
        if end > len(data):
            continue
        candidate = data[index:end]
        try:
            loader(candidate)
        except Exception:
            continue
        candidates.append((candidate, index))

    if not candidates:
        return None
    # Prefer the structure whose end is closest to the end of the record.
    candidates.sort(key=lambda item: item[1] + len(item[0]), reverse=True)
    return candidates[0]


def _extract_utf16_strings(data: bytes) -> list[str]:
    strings = []
    current = bytearray()
    for index in range(0, len(data) - 1, 2):
        low = data[index]
        high = data[index + 1]
        if high == 0 and 0x20 <= low < 0x7F:
            current.append(low)
        else:
            if len(current) >= 4:
                strings.append(current.decode("ascii", errors="replace"))
            current = bytearray()
    if len(current) >= 4:
        strings.append(current.decode("ascii", errors="replace"))
    return strings


def parse_certificate_record(data: bytes) -> dict | None:
    """Parse the certificate record stored for a %3 or %7 token."""
    found = find_der_blob(data, x509.load_der_x509_certificate)
    if not found:
        return None
    der, offset = found
    certificate = x509.load_der_x509_certificate(der)
    strings = _extract_utf16_strings(data[:offset])
    return {
        "der": der,
        "offset": offset,
        "certificate": certificate,
        "thumbprint": certificate.fingerprint(hashes.SHA1()).hex(),
        "friendly_name": strings[0] if strings else "",
        "provider": strings[1] if len(strings) > 1 else "",
    }


def parse_certificate_request_record(data: bytes) -> dict | None:
    """Parse the certificate request record stored for a %4 or %8 token."""
    found = find_der_blob(data, x509.load_der_x509_csr)
    if not found:
        return None
    der, offset = found
    request = x509.load_der_x509_csr(der)
    strings = _extract_utf16_strings(data[:offset])
    return {
        "der": der,
        "offset": offset,
        "request": request,
        "friendly_name": strings[0] if strings else "",
    }


def build_pfx(
    private_key_pem: bytes, certificate: x509.Certificate, password: str
) -> bytes:
    """Build a PKCS#12 file from a private key in PEM form and a certificate."""
    private_key = serialization.load_pem_private_key(
        private_key_pem, password=None
    )
    if password:
        encryption = serialization.BestAvailableEncryption(password.encode())
    else:
        encryption = serialization.NoEncryption()
    return pkcs12.serialize_key_and_certificates(
        name=certificate.subject.rfc4514_string().encode(),
        key=private_key,
        cert=certificate,
        cas=None,
        encryption_algorithm=encryption,
    )


def certificate_to_pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def describe_certificate(certificate: x509.Certificate) -> str:
    return (
        f"subject={certificate.subject.rfc4514_string()}  "
        f"issuer={certificate.issuer.rfc4514_string()}  "
        f"not_before={certificate.not_valid_before_utc.isoformat()}  "
        f"not_after={certificate.not_valid_after_utc.isoformat()}"
    )


def describe_key(key: RSA.RsaKey) -> str:
    return f"RSA {key.size_in_bits()} bits  e={key.e}"
