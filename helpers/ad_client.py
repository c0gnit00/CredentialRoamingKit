#!/usr/bin/env python3
"""Active Directory connection and LDAP helpers for Credential Roaming.

The connection layer uses bloodyAD/badldap, so it supports every
authentication method those tools support:

* NTLM with a password
* NTLM with an NT hash
* Kerberos with a password or NT hash (a TGT is requested automatically)
* Kerberos with an AES or RC4 key
* Kerberos with a ccache, kirbi or keytab file
* Kerberos PKINIT with a PFX/PEM certificate

badldap corrects clock skew while it negotiates authentication.  When the
separate impacket TGT request fails because of clock skew the caller can fall
back to badldap's own password authentication, which works without faketime.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from typing import Any

# Allow running this file directly from the helpers directory.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from bloodyAD import Config, ConnectionHandler
from impacket.krb5 import constants
from impacket.krb5.ccache import CCache
from impacket.krb5.kerberosv5 import KerberosError, getKerberosTGT
from impacket.krb5.types import Principal

from helpers.roaming import (
    ATTRIBUTE_ACCOUNT_CREDENTIALS,
    ATTRIBUTE_MASTER_KEYS,
    ATTRIBUTE_TIMESTAMP,
    parse_roaming_token,
    sid_to_string,
    tokens_from_values,
)

TIME_SKEW_HELP = (
    "Kerberos reported clock skew.  Either let badldap authenticate with the "
    "password (the default fallback) or request the TGT with a corrected "
    "clock:\n"
    "  faketime -f \"@$(ntpdate -q <dc-host> | cut -d ' ' -f 1,2)\" \\\n"
    "    getTGT.py -dc-ip <DC-IP> '<domain>/<user>:<password>'"
)


def add_connection_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the authentication and connection arguments shared by the scripts."""
    authentication = parser.add_argument_group("authentication")
    authentication.add_argument(
        "-d",
        "--domain",
        help="Active Directory domain, for example example.com",
    )
    authentication.add_argument(
        "-u",
        "--username",
        help="Account name, for example jdoe or DOMAIN\\jdoe",
    )
    authentication.add_argument(
        "-p",
        "--password",
        help="Password, LMHASH:NTHASH, AES key or RC4 key depending on the mode",
    )
    authentication.add_argument(
        "-H",
        "--nthash",
        help="NT hash of the account, used for NTLM or RC4 Kerberos",
    )
    authentication.add_argument(
        "-k",
        "--kerberos",
        action="store_true",
        help="Force Kerberos authentication (implied by credentials and ticket options)",
    )
    authentication.add_argument(
        "--ntlm",
        action="store_true",
        help="Force NTLM instead of the default Kerberos authentication",
    )
    authentication.add_argument(
        "--ccache",
        help="Kerberos credential cache to use",
    )
    authentication.add_argument(
        "--kirbi",
        help="Kerberos kirbi ticket to use",
    )
    authentication.add_argument(
        "--keytab",
        help="Kerberos keytab to use",
    )
    authentication.add_argument(
        "--pfx",
        help="PFX or PEM certificate for PKINIT, optionally PFX:PASSWORD",
    )
    authentication.add_argument(
        "--pfx-password",
        help="Password of the PFX certificate",
    )
    authentication.add_argument(
        "--aes-key",
        help="Kerberos AES key (128 or 256 bit) in hexadecimal",
    )
    authentication.add_argument(
        "--rc4-key",
        help="Kerberos RC4 key, usually the NT hash, in hexadecimal",
    )
    authentication.add_argument(
        "--no-tgt",
        action="store_true",
        help="Do not request a separate TGT, let badldap authenticate directly",
    )
    authentication.add_argument(
        "--tgt-output",
        help="Where to save a TGT requested from a password, hash or key",
    )

    connection = parser.add_argument_group("connection")
    connection.add_argument(
        "--host",
        help="Domain controller host name, required for Kerberos",
    )
    connection.add_argument(
        "--dc-ip",
        help="Domain controller IP address",
    )
    connection.add_argument(
        "--gc",
        action="store_true",
        help="Use the Global Catalog port",
    )
    connection.add_argument(
        "--ldaps",
        action="store_true",
        help="Use LDAP over TLS",
    )
    connection.add_argument(
        "--dns",
        help="DNS server used to resolve Active Directory names",
    )
    connection.add_argument(
        "--timeout",
        type=int,
        default=0,
        help="LDAP connection timeout in seconds",
    )


def _split_identity(args: argparse.Namespace) -> tuple[str, str]:
    """Return the domain and user name, accepting DOMAIN\\user as well."""
    domain = args.domain or ""
    username = args.username or ""

    if "\\" in username:
        prefix, username = username.split("\\", 1)
        domain = domain or prefix
    elif "/" in username and not username.startswith("/"):
        prefix, username = username.split("/", 1)
        domain = domain or prefix

    # A DOMAIN\user prefix is often the NetBIOS name.  When the controller is
    # given as a fully qualified name, prefer its DNS suffix as the realm.
    if "." not in domain and args.host and "." in args.host:
        try:
            ipaddress.ip_address(args.host)
        except ValueError:
            domain = args.host.split(".", 1)[1]

    if not username:
        raise ValueError("A user name is required, use -u or --username")
    if not domain:
        raise ValueError("A domain is required, use -d or --domain")

    return domain, username


def _ticket_requested(args: argparse.Namespace) -> bool:
    if getattr(args, "ntlm", False):
        return False
    return bool(
        args.kerberos
        or args.ccache
        or args.kirbi
        or args.keytab
        or args.pfx
        or args.aes_key
        or args.rc4_key
        or args.password
        or args.nthash
    )


def _strip_hex_prefix(value: str) -> str:
    value = value.strip()
    if value.lower().startswith("0x"):
        value = value[2:]
    return value


def _nt_hash_from_password(password: str | None) -> str | None:
    """Return the NT half of an LMHASH:NTHASH password value."""
    if not password or ":" not in password:
        return None
    lm_hash, nt_hash = password.split(":", 1)
    if len(nt_hash) != 32:
        return None
    try:
        int(nt_hash, 16)
        if lm_hash:
            int(lm_hash, 16)
    except ValueError:
        return None
    return nt_hash


def acquire_tgt(args: argparse.Namespace) -> str:
    """Request a TGT with impacket and save it as a ccache file.

    The returned path can be handed to badldap.  A KerberosError is raised when
    the KDC rejects the request, for example because of clock skew.
    """
    domain, username = _split_identity(args)

    password = args.password or ""
    lmhash = b""
    nthash = b""
    aes_key = ""

    password_pair = _nt_hash_from_password(args.password)
    if args.nthash:
        nthash = bytes.fromhex(_strip_hex_prefix(args.nthash))
        password = ""
    elif password_pair:
        nthash = bytes.fromhex(password_pair)
        password = ""
    elif args.aes_key:
        aes_key = _strip_hex_prefix(args.aes_key)
        password = ""
    elif args.rc4_key:
        nthash = bytes.fromhex(_strip_hex_prefix(args.rc4_key))
        password = ""

    client_name = Principal(
        username, type=constants.PrincipalNameType.NT_PRINCIPAL.value
    )
    tgt, cipher, old_session_key, session_key = getKerberosTGT(
        clientName=client_name,
        password=password,
        domain=domain,
        lmhash=lmhash,
        nthash=nthash,
        aesKey=aes_key,
        kdcHost=args.dc_ip,
    )

    output_path = args.tgt_output or f"{username}.ccache"
    ccache = CCache()
    ccache.fromTGT(tgt, old_session_key, session_key)
    ccache.saveFile(output_path)
    return output_path


def build_config(args: argparse.Namespace, use_tgt: str | None = None) -> Config:
    """Translate the command line arguments into a bloodyAD Config."""
    domain, username = _split_identity(args)
    host = args.host or args.dc_ip
    if not host:
        raise ValueError("A domain controller is required, use --host or --dc-ip")

    kerberos = _ticket_requested(args)
    if kerberos and not args.host:
        raise ValueError(
            "Kerberos needs the domain controller host name, use --host"
        )

    scheme = "ldap"
    if args.gc:
        scheme = "gc"
    elif args.ldaps:
        scheme = "ldaps"

    config = Config(
        domain=domain,
        username=username,
        host=host,
        dcip=args.dc_ip or "",
        scheme=scheme,
        kerberos=kerberos,
        krb_args=[] if kerberos else None,
        dns=args.dns or "",
        timeout=args.timeout,
    )

    if use_tgt:
        config.key = use_tgt
        config.krbformat = "ccache"
    elif args.ccache:
        config.key = args.ccache
        config.krbformat = "ccache"
    elif args.kirbi:
        config.key = args.kirbi
        config.krbformat = "kirbi"
    elif args.keytab:
        config.key = args.keytab
        config.krbformat = "keytab"
    elif args.pfx:
        certificate = args.pfx
        certificate_password = args.pfx_password or args.password or ""
        if ":" in certificate and not os.path.exists(certificate):
            certificate, certificate_password = certificate.split(":", 1)
        config.certificate = certificate
        config.crt = certificate
        config.password = certificate_password
    elif args.aes_key:
        config.password = _strip_hex_prefix(args.aes_key)
        config.format = "aes"
    elif args.rc4_key:
        config.password = _strip_hex_prefix(args.rc4_key)
        config.format = "rc4"
    elif args.nthash and kerberos:
        config.password = _strip_hex_prefix(args.nthash)
        config.format = "rc4"
    elif args.nthash:
        config.nthash = _strip_hex_prefix(args.nthash)
    elif args.password:
        password_pair = _nt_hash_from_password(args.password)
        if password_pair and kerberos:
            config.password = password_pair
            config.format = "rc4"
        elif password_pair:
            config.nthash = password_pair
        else:
            config.password = args.password

    return config


def prepare_config(args: argparse.Namespace) -> Config:
    """Build a Config, requesting a TGT first when that is possible.

    A TGT is only requested for password and hash based Kerberos.  If impacket
    cannot obtain it, for example because the local clock is far from the DC
    clock, the connection falls back to badldap's own authentication code.
    """
    domain, username = _split_identity(args)
    kerberos = _ticket_requested(args)
    has_password_material = bool(
        args.password or args.nthash or args.aes_key or args.rc4_key
    )
    ticket_supplied = bool(args.ccache or args.kirbi or args.keytab or args.pfx)

    if kerberos and has_password_material and not ticket_supplied and not args.no_tgt:
        try:
            tgt_path = acquire_tgt(args)
            print(f"[*] TGT saved to {tgt_path}")
            return build_config(args, use_tgt=tgt_path)
        except KerberosError as error:
            error_code = getattr(error.getErrorCode(), "value", error.getErrorCode())
            print(f"[!] Could not request a TGT: {error}")
            if error_code == constants.ErrorCodes.KRB_AP_ERR_SKEW.value:
                print(TIME_SKEW_HELP)
            elif error_code == constants.ErrorCodes.KDC_ERR_ETYPE_NOSUPP.value:
                print(
                    "The KDC does not accept the RC4 encryption type.  Supply "
                    "the account's AES key with --aes-key instead of a password "
                    "or NT hash."
                )
            print("[*] Falling back to badldap password authentication")
        except Exception as error:  # noqa: BLE001 - report the real failure
            print(f"[!] Could not request a TGT: {error}")
            print("[*] Falling back to badldap password authentication")

    return build_config(args)


def _escape_filter(value: str) -> str:
    """Escape a value for an LDAP search filter (RFC 4515)."""
    escaped = []
    for character in value:
        if character in "\\*()\x00":
            escaped.append(f"\\{ord(character):02x}")
        else:
            escaped.append(character)
    return "".join(escaped)


def _first_attribute(
    attributes: dict[str, list[Any]], name: str, default: str = ""
) -> str:
    values = attributes.get(name) or attributes.get(name.lower())
    if not values:
        return default
    value = values[0]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


async def fetch_roaming_attributes(
    config: Config,
    identity: str,
    distinguished_name: bool = False,
    search_base: str | None = None,
) -> dict[str, Any]:
    """Read the Credential Roaming attributes of one account."""
    connection = ConnectionHandler(config=config)
    ldap = await connection.getLdap()

    try:
        base = search_base or ldap.domainNC
        if distinguished_name:
            query = "(objectClass=*)"
            scope = 0
            base = identity
        else:
            escaped = _escape_filter(identity)
            query = (
                "(&(objectClass=user)(|(sAMAccountName="
                f"{escaped})(userPrincipalName={escaped})))"
            )
            scope = 2

        requested = [
            "distinguishedName",
            "sAMAccountName",
            "userPrincipalName",
            "objectSid",
            ATTRIBUTE_MASTER_KEYS,
            ATTRIBUTE_ACCOUNT_CREDENTIALS,
            ATTRIBUTE_TIMESTAMP,
        ]

        entries = []
        async for entry, error in ldap.pagedsearch(
            query,
            requested,
            tree=base,
            search_scope=scope,
            raw=True,
        ):
            if error is not None:
                raise RuntimeError(f"LDAP search failed: {error}")
            if entry:
                entries.append(entry)

        if not entries:
            raise LookupError(f"No directory entry found for {identity}")
        if len(entries) > 1:
            raise LookupError(
                f"The search returned {len(entries)} entries, use a full DN or "
                "a unique account name"
            )

        entry = entries[0]
        attributes = entry.get("attributes", {})
        dn = (
            _first_attribute(attributes, "distinguishedName")
            or entry.get("objectName")
            or identity
        )

        raw_sid = (attributes.get("objectSid") or [b""])[0]
        sid = sid_to_string(raw_sid) if raw_sid else ""

        master_keys = tokens_from_values(
            attributes.get(ATTRIBUTE_MASTER_KEYS, [])
        )
        account_credentials = tokens_from_values(
            attributes.get(ATTRIBUTE_ACCOUNT_CREDENTIALS, [])
        )

        tokens = []
        for blob in master_keys + account_credentials:
            try:
                tokens.append(parse_roaming_token(blob))
            except ValueError as error:
                print(f"[!] Skipping an invalid roaming token: {error}")

        return {
            "distinguished_name": dn,
            "sam_account_name": _first_attribute(attributes, "sAMAccountName"),
            "user_principal_name": _first_attribute(
                attributes, "userPrincipalName"
            ),
            "sid": sid,
            "master_keys": master_keys,
            "account_credentials": account_credentials,
            "roaming_timestamp": (
                attributes.get(ATTRIBUTE_TIMESTAMP) or [b""]
            )[0],
            "tokens": tokens,
        }
    finally:
        await connection.closeLdap()


def main() -> int:
    """Small standalone check: read one account and print a summary."""
    parser = argparse.ArgumentParser(
        description="Read Credential Roaming attributes for one account"
    )
    parser.add_argument("identity", help="Account name or distinguished name")
    parser.add_argument(
        "--dn",
        action="store_true",
        help="Treat the identity as a distinguished name",
    )
    add_connection_arguments(parser)
    args = parser.parse_args()

    try:
        config = prepare_config(args)
        import asyncio

        result = asyncio.run(
            fetch_roaming_attributes(config, args.identity, args.dn)
        )
    except Exception as error:  # noqa: BLE001 - command line tool
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print(f"Distinguished name : {result['distinguished_name']}")
    print(f"Account name       : {result['sam_account_name']}")
    print(f"User principal     : {result['user_principal_name']}")
    print(f"Security identifier: {result['sid']}")
    for token in result["tokens"]:
        print(
            f"%{token.token_type}  {token.identifier}  {token.type_name}  "
            f"{token.data_size} bytes"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
