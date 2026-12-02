# CredentialRoamingKit

CredentialRoamingKit is a small Python toolkit for reading and decrypting Windows **Credential Roaming** data from Active Directory. It reads the `msPKIDPAPIMasterKeys` and `msPKIAccountCredentials` attributes of a user, extracts the DPAPI master keys, decrypts the protected private keys, certificates, certificate requests and saved credentials, and rebuilds a Windows profile tree plus readable output files such as PEM keys, DER certificates, CSR files and PFX bundles.

The kit is written for penetration testers, incident responders and system administrators who need to understand what Windows Credential Roaming stores for an account. It is also written so that someone new to Active Directory, DPAPI or Kerberos can follow the workflow step by step.

Use it only against systems you own or have explicit permission to test. Reading and decrypting another user's private keys and saved credentials is sensitive and may be illegal without authorization.

The examples use the lab values `htb-airways.htb`, `DC01.htb-airways.htb`, `192.168.37.1`, `ext.dmalik`, `w.zhang` and `HelloKitty`. Replace them with your own domain, controller, account and password when you run the tools.

## What is Credential Roaming?

Credential Roaming is a Windows feature that lets a domain user's certificates, private keys, certificate requests and saved credentials follow the user between computers. Instead of storing this material only in the local user profile, Windows stores it in two Active Directory attributes on the user object, so the same material is available on every domain-joined machine the user signs in to.

The two attributes are `msPKIDPAPIMasterKeys` and `msPKIAccountCredentials`. The first one contains DPAPI master keys. The second one contains roaming tokens such as private keys, certificates, certificate requests and saved credentials. The tokens are protected with DPAPI, and DPAPI needs a master key plus the user's password, NT hash, user SHA1 or a domain backup key to decrypt them.

The kit reads those attributes, extracts the master key, decrypts the tokens and writes the recovered material back out as normal files. In the lab example the recovered material includes a client certificate and its private key for `webmail.htb-airways.htb`, which is why the kit can explain the IIS `403` response: without a valid client certificate IIS returns `403`, and with the rebuilt PFX it returns `200`.

## What the kit does

The kit performs four main jobs. It reads the roaming attributes from a live domain controller over LDAP. It extracts DPAPI master keys from the attributes or from saved token files. It decrypts the roaming tokens with a master key. It rebuilds a Windows-style profile tree and exports readable keys, certificates, requests, credentials and PFX files.

The kit does not attack the domain controller. It authenticates with credentials you supply and reads the attributes that the account is allowed to read. If the account cannot read the attributes, the tools report the LDAP error instead of bypassing it.

## Repository layout

```text
CredentialRoamingKit/
├── read_account_credentials.py          # main decryption tool
├── helpers/
│   ├── ad_client.py                     # LDAP connection and authentication
│   ├── read_credentials_attribute.py    # read the two roaming attributes
│   ├── extract_masterkey.py             # extract/crack/decrypt master keys (live or offline)
│   ├── info_about_roaming_token.py      # inspect a token header and payload
│   ├── roaming.py                       # standard library token/LDIF helpers
│   └── dpapi_tools.py                   # DPAPI, CAPI, CNG, certificate and PFX helpers
├── requirements.txt
└── README.md
```

The top-level `read_account_credentials.py` is the main tool that most users run last. Everything under `helpers/` is either a supporting command-line script or a library used by the main tool.

## What each script is for

| Script | What it does | When to use it |
| --- | --- | --- |
| `read_account_credentials.py` | Reads an LDIF file or a single roaming token, decrypts every supported token type, rebuilds the profile tree, writes PEM/DER/CSR/credential files and creates PFX files. | Use this after you have a master key and want the recovered keys, certificates and PFX. |
| `helpers/read_credentials_attribute.py` | Connects to a domain controller, authenticates with the credentials you supply, reads `msPKIDPAPIMasterKeys` and `msPKIAccountCredentials`, prints a token summary and writes an LDIF file. | Use this first when the data is still in Active Directory. |
| `helpers/extract_masterkey.py` | Reads an LDIF file, a `%0` token, a `%9` token, a saved token payload or a live domain controller, writes the master key file, generates john/hashcat hashes and decrypts the master key when a credential is supplied. | Use this between reading the attributes and decrypting the account credentials. |
| `helpers/info_about_roaming_token.py` | Prints the header and payload fields of a roaming token and can dump the payload to files. It only uses the Python standard library. | Use this to inspect a token, check its SHA1, or debug an unexpected token type. |
| `helpers/ad_client.py` | Shared LDAP and authentication layer, and a small standalone check that reads one account and prints a token summary. | Use this as a library or as a quick connectivity test. |
| `helpers/roaming.py` | Pure standard-library helpers for token parsing, DN-With-Binary values, SID conversion, LDIF reading and LDIF writing. | Use this as a library when you want to inspect roaming data without installing DPAPI dependencies. |
| `helpers/dpapi_tools.py` | DPAPI decryption, master key decryption, DPAPImk hash generation, CAPI/CNG parsing, certificate parsing and PFX creation. | Use this as a library when you are extending the kit. |

## Requirements

The kit needs Python 3.10 or newer, `pip`, and the packages in `requirements.txt`. The tested versions are impacket 0.13.1, dploot 4.1.3, bloodyAD 2.5.7 and cryptography 44.0.2. The requirements file does not pin versions so that newer compatible releases can be installed.

The optional tools are `faketime`, `ntpdate`, `john` and `hashcat`. `faketime` and `ntpdate` are used to correct Kerberos clock skew. `john` and `hashcat` are used to crack DPAPI master key hashes when the user's password is unknown.

## Installation

Run these commands from the parent directory of the kit:

```bash
cd CredentialRoamingKit
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

On Debian or Ubuntu the optional tools can be installed with:

```bash
sudo apt install faketime ntpdate john hashcat
```

After activation, the `python` command points at the virtual environment and the dependencies are available to every script in the kit.

## Quick start: the normal workflow

The normal workflow has three steps. Read the roaming attributes from Active Directory, extract and decrypt the DPAPI master key, then decrypt the account credentials and build the PFX. Each step writes a file that the next step reads.

### Step 1: Read the roaming attributes

```bash
python helpers/read_credentials_attribute.py w.zhang \
  -d htb-airways.htb \
  -u ext.dmalik -p 'HTB-AirwaysAudit2026!' \
  --host DC01.htb-airways.htb --dc-ip 192.168.37.1 \
  -o w.zhang_roaming.ldif
```

The positional argument `w.zhang` is the account whose attributes are read. The `-u` and `-p` options are the credentials used to bind to LDAP. The `-d` option is the DNS domain name. The `--host` option is the domain controller host name and is required for Kerberos. The `--dc-ip` option is the address used to reach that controller.

The script prints the distinguished name, the account name, the SID, the number of master key values, the number of account credential values and a one-line summary for every token. It also writes an LDIF file containing the raw tokens and the account metadata `objectSid`, `sAMAccountName` and `userPrincipalName`, so the offline tools do not need another LDAP connection.

The token summary looks like this:

```text
%0  3a9ec83a-07a0-4ba4-8b6b-a29740437cd6  DPAPI master key  740 bytes  sha1 ok
%1  ab6687579da364261a32405c715f3ae4_5588fde4-73b9-4f6b-9224-e3eefe95d12e  CAPI RSA private key  2096 bytes  sha1 ok
%9  202902EEC7D67EB9130191EEF23305142F9027B8  CNG private key  2349 bytes  sha1 ok
%3  D9CBDFF0E4C741E1247F6D0D2770A71E3F2AFEF0  CAPI certificate  2033 bytes  sha1 ok
```

The `sha1 ok` text means the SHA1 field stored in the token header matches the SHA1 of the token payload. A mismatch means the LDIF or the token was modified or truncated.

### Step 2: Extract and decrypt the DPAPI master key

```bash
python helpers/extract_masterkey.py w.zhang_roaming.ldif \
  --sid S-1-5-21-2807179013-311950797-2107105437-5626 \
  --output-dir masterkeys
```

This reads the LDIF, finds the `%0` master key token, writes the raw master key file to `masterkeys/<guid>`, and writes a john/hashcat compatible hash file to `masterkeys/<guid>.hash`. The hash file contains three lines with contexts `1`, `2` and `3` so that john can try the SHA1 user key, the NT hash user key and the Protected Users derivation.

If you know the user's password, decrypt the master key directly:

```bash
python helpers/extract_masterkey.py w.zhang_roaming.ldif \
  --sid S-1-5-21-2807179013-311950797-2107105437-5626 \
  --password 'HelloKitty' \
  --output-dir masterkeys
```

If you only know the NT hash, use `--nthash`. If you have the user's DPAPI SHA1 key, use `--user-sha1`. If you have the domain backup key, use `--domain-backup-key`. A successful decryption writes `masterkeys/<guid>.masterkey` in binary form and `masterkeys/<guid>.masterkey.hex` in hexadecimal form. The main tool accepts either form.

If you do not know any credential, crack the hash with john or hashcat:

```bash
john --format=DPAPImk --wordlist=/usr/share/wordlists/rockyou.txt masterkeys/<guid>.hash

hashcat -m 15300 masterkeys/<guid>.hash /usr/share/wordlists/rockyou.txt
```

The john `DPAPImk` format accepts the generated lines including the `username:` prefix. The hashcat mode for DPAPI master key version 1 is `15300`.

### Step 3: Decrypt the account credentials

```bash
python read_account_credentials.py w.zhang_roaming.ldif \
  --masterkey masterkeys/<guid>.masterkey.hex \
  --sid S-1-5-21-2807179013-311950797-2107105437-5626 \
  --output-dir w.zhang-roaming \
  --pfx-password webmail
```

The `--masterkey` option accepts a hexadecimal master key or a file containing the binary or hexadecimal key. Repeat the option to supply several master keys. The `--sid` option is the SID of the account that owns the master key. The `--output-dir` option is where the profile tree and the readable files are written. The `--pfx-password` option sets the password of the generated PFX files.

The script decrypts every supported token type, writes a Windows-style profile tree under `profile/`, writes readable material under `decrypted/`, and pairs private keys with certificates whose RSA modulus matches to create PFX files. When the same RSA key appears twice, for example as a CAPI `%1` key and a CNG `%9` key, the certificate is paired only once so the PFX is not overwritten.

### Step 4: Use the PFX

The generated PFX can be used as a client certificate. The lab webmail endpoint returns `403` without a valid client certificate and `200` with the rebuilt PFX:

```bash
curl -sk \
  --cert-type P12 \
  --cert 'w.zhang-roaming/decrypted/pfx/<name>.pfx:webmail' \
  --resolve webmail.htb-airways.htb:443:192.168.37.1 \
  https://webmail.htb-airways.htb/
```

Add `--resolve <host>:443:<ip>` when the host name does not resolve locally. If the PFX was created without a password, omit the `:<password>` suffix and use only the path.

## Detailed script reference

### read_account_credentials.py

`read_account_credentials.py` is the main decryption tool. It reads an LDIF file written by `read_credentials_attribute.py`, or a single roaming token file, or a token supplied with `--hex`. It then decrypts every supported token type with the master key you supply.

The tool writes two output trees. `profile/` follows the layout Windows uses under `%APPDATA%\Microsoft\Protect`, `Crypto` and `SystemCertificates`. `decrypted/` contains the readable material: PEM private keys, DER and PEM certificates, CSR files, saved credentials and PFX files. It also writes `summary.txt` with the account, SID, key count, certificate count and PFX paths.

The main options are `input`, `--hex`, `--sid`, `--account`, `--masterkey`, `--output-dir` and `--pfx-password`. The `--account` option only changes the account name shown in output and is useful when the input token does not contain metadata.

Example with an LDIF file:

```bash
python read_account_credentials.py w.zhang_roaming.ldif \
  --masterkey masterkeys/<guid>.masterkey.hex \
  --output-dir w.zhang-roaming \
  --pfx-password webmail
```

Example with a single full token:

```bash
python read_account_credentials.py --hex '<token-hex>' --output-dir token-output
```

The script does not connect to Active Directory. It works fully offline, which is useful when you already have the LDIF file or when you want to reproduce the result on another machine.

### helpers/read_credentials_attribute.py

`read_credentials_attribute.py` is the live reader. It connects to a domain controller with the authentication options shared by `helpers/ad_client.py`, reads the two roaming attributes and writes an LDIF file. It can search by `sAMAccountName`, by user principal name, or by distinguished name when `--dn` is used.

The positional argument is the account to read. The `-o` option sets the LDIF output path. The `--save-tokens` option writes the payload of every token to a directory, which is useful when you want to feed a single `%0` token to `extract_masterkey.py`. The `--search-base` option changes the LDAP base used for the user search.

Example:

```bash
python helpers/read_credentials_attribute.py w.zhang \
  -d htb-airways.htb \
  -u ext.dmalik -p 'HTB-AirwaysAudit2026!' \
  --host DC01.htb-airways.htb --dc-ip 192.168.37.1 \
  -o w.zhang_roaming.ldif \
  --save-tokens w.zhang-tokens
```

When a password or NT hash is supplied, Kerberos is used by default and a TGT is requested with impacket. If the TGT request fails because of clock skew, the script prints the `faketime` command and falls back to badldap's own Kerberos authentication, which corrects the skew automatically. Use `--ntlm` to force NTLM instead. Use `--no-tgt` to skip the separate impacket TGT request and let badldap authenticate directly.

### helpers/extract_masterkey.py

`extract_masterkey.py` extracts and decrypts DPAPI master keys. It accepts an LDIF file, a `%0` token file, a `%9` token file, a saved token payload, a hexadecimal token, or a live domain controller when `--live` is used.

The offline options are `input`, `--hex`, `--guid`, `--output-dir`, `--sid`, `--username`, `--password`, `--nthash`, `--user-sha1` and `--domain-backup-key`. The `--guid` option is only used when `--hex` contains a bare master key without a GUID. The `--username` option adds the account name to the john hash lines.

The live options are `--live`, `--bind-domain`, `--bind-user`, `--dn`, `--bind-password`, `--bind-hash`, `--bind-aes-key`, `--bind-rc4-key`, `--dc-host`, `--dc-ip`, `--ccache`, `--ntlm`, `--no-tgt`, `--tgt-output`, `--ldaps`, `--gc`, `--dns` and `--timeout`. The `--bind-*` options authenticate to LDAP. The `--password`, `--nthash`, `--user-sha1` and `--domain-backup-key` options are used only to decrypt the master key.

When `msPKIDPAPIMasterKeys` is absent, the script recovers the master key embedded in a `%9` CNG token. This is common when the roaming data contains a CNG key but the separate master key attribute is missing or unreadable.

Offline example:

```bash
python helpers/extract_masterkey.py w.zhang_roaming.ldif \
  --sid S-1-5-21-2807179013-311950797-2107105437-5626 \
  --password 'HelloKitty' \
  --output-dir masterkeys
```

Live example:

```bash
python helpers/extract_masterkey.py w.zhang --live \
  --bind-domain htb-airways.htb \
  --bind-user ext.dmalik --bind-password 'HTB-AirwaysAudit2026!' \
  --dc-host DC01.htb-airways.htb --dc-ip 192.168.37.1 \
  --output-dir masterkeys \
  --password 'HelloKitty'
```

### helpers/info_about_roaming_token.py

`info_about_roaming_token.py` is the token inspector. It prints the token type, identifier, modified time, flags, provider data size, data size, SHA1 field, SHA1 of the data, whether the SHA1 matches, the first bytes of the payload and the profile path Windows would use.

It accepts a token as a file path or as hexadecimal text. Use `--hex` to force the positional argument to be treated as hexadecimal even if a file with that name exists. Use `--ldif` to print every token in an LDIF dump. Use `--dump-data DIRECTORY` to write the payload of every token to files.

Examples:

```bash
python helpers/info_about_roaming_token.py --hex '<token-hex>'
python helpers/info_about_roaming_token.py token.bin
python helpers/info_about_roaming_token.py --ldif w.zhang_roaming.ldif
python helpers/info_about_roaming_token.py --ldif w.zhang_roaming.ldif --dump-data tokens
```

This script only uses the Python standard library, so it also works when the DPAPI dependencies are not installed.

### helpers/ad_client.py

`ad_client.py` is the shared LDAP and authentication layer. It supports password, NT hash, AES key, RC4 key, ccache, kirbi, keytab and PKINIT certificate authentication. It requests a TGT with impacket when password or hash material is supplied, and it falls back to badldap authentication when the TGT request fails because of clock skew.

The file also has a small standalone mode that reads one account and prints a token summary. This is useful for testing connectivity before running the full workflow:

```bash
python helpers/ad_client.py w.zhang \
  -d htb-airways.htb -u ext.dmalik -p 'HTB-AirwaysAudit2026!' \
  --host DC01.htb-airways.htb --dc-ip 192.168.37.1
```

### helpers/roaming.py

`roaming.py` contains the standard-library helpers. It parses the 132-byte roaming token header, reads DN-With-Binary values, converts binary SIDs to `S-R-I-S` text, reads LDIF files and writes LDIF files. It does not need impacket, dploot or cryptography.

### helpers/dpapi_tools.py

`dpapi_tools.py` contains the cryptographic helpers. It decrypts DPAPI blobs with 3DES/SHA1 and AES/SHA512, decrypts master keys with password, NT hash, user SHA1 or a domain backup key, builds DPAPImk hashes, parses CAPI private key files, parses CNG MIB1 transport blobs and RSA2 key blobs, parses certificates and CSRs, and builds PFX files.

## Authentication guide

`read_credentials_attribute.py` and `helpers/ad_client.py` support the full set of authentication options below. The live mode of `extract_masterkey.py` supports the same password, NT hash, AES key, RC4 key and ccache styles through its `--bind-password`, `--bind-hash`, `--bind-aes-key`, `--bind-rc4-key` and `--ccache` options. The table below lists the options used by the live reader and the shared client.

| Option | Authentication |
| --- | --- |
| `-p PASSWORD` | Password. Kerberos is used by default. |
| `-H NTHASH` | NT hash. Kerberos RC4 is used by default. |
| `--aes-key HEX` | Kerberos AES key. |
| `--rc4-key HEX` | Kerberos RC4 key, usually the NT hash. |
| `--ccache FILE` | Kerberos credential cache containing a TGT. |
| `--kirbi FILE` | Kerberos kirbi ticket. |
| `--keytab FILE` | Kerberos keytab. |
| `--pfx FILE` | PKINIT with a PFX or PEM certificate. |
| `--pfx-password PASSWORD` | Password of the PKINIT PFX. |
| `--ntlm` | Force NTLM instead of Kerberos. |
| `--no-tgt` | Do not request a separate TGT. Let badldap authenticate directly. |
| `--tgt-output FILE` | Where to save a TGT requested from a password, hash or key. |

Kerberos is the default when credentials are supplied because it is the normal Windows domain authentication method and it avoids sending the password to each service. NTLM is still available with `--ntlm`, but some domains disable NTLM entirely, in which case NTLM fails with `SEC_E_UNSUPPORTED_FUNCTION`.

Examples:

```bash
# Kerberos with a ccache
python helpers/read_credentials_attribute.py w.zhang \
  -d htb-airways.htb -u ext.dmalik \
  --ccache ext.dmalik.ccache \
  --host DC01.htb-airways.htb --dc-ip 192.168.37.1

# NTLM with an NT hash
python helpers/read_credentials_attribute.py w.zhang \
  -d htb-airways.htb -u ext.dmalik -H <NT_HASH> --ntlm \
  --host DC01.htb-airways.htb --dc-ip 192.168.37.1

# PKINIT
python helpers/read_credentials_attribute.py w.zhang \
  -d htb-airways.htb -u ext.dmalik \
  --pfx admin.pfx --pfx-password '<pfx-password>' \
  --host DC01.htb-airways.htb --dc-ip 192.168.37.1
```

The `--host` option must be the domain controller host name for Kerberos. The `--dc-ip` option is the address used to reach it. If the host name does not resolve, add it to `/etc/hosts` or use the `--dns` option.

## Time skew and Kerberos

Kerberos rejects requests when the client clock is too far from the domain controller clock. The usual error is `KRB_AP_ERR_SKEW` or `Clock skew too great`. badldap adjusts the clock automatically while it authenticates, so password authentication still works even when the local clock is wrong. To create a reusable ccache with impacket, run `getTGT.py` under `faketime` with the domain controller time:

```bash
faketime -f "@$(ntpdate -q DC01.htb-airways.htb | cut -d ' ' -f 1,2)" \
  getTGT.py -dc-ip 192.168.37.1 \
  'htb-airways.htb/ext.dmalik:HTB-AirwaysAudit2026!'
```

The `ntpdate -q` command queries the domain controller and prints its time. The `cut` command keeps the date and time fields. The `faketime` command runs `getTGT.py` with that time, so impacket can request a TGT without the skew error. Then pass the resulting `ext.dmalik.ccache` file with `--ccache`. The kit prints this guidance automatically when impacket reports `KRB_AP_ERR_SKEW`.

## Token types

Credential Roaming uses a small set of token types. The first two characters of a token are `%` and the type digit, followed by a backslash and the token identifier.

| Type | Meaning | Handling |
| --- | --- | --- |
| `%0` | DPAPI master key | Saved under `Protect/<SID>/` and used to decrypt the other tokens. |
| `%1` | CAPI RSA private key | DPAPI decrypted, written as `.rsa2`, `.pem` and a profile file. |
| `%2` | CAPI DSA private key | Decrypted with the CAPI path and written as `.dsa`. |
| `%3` | CAPI certificate | Written as DER and PEM. |
| `%4` | CAPI certificate request | Written as a CSR. |
| `%5` | Saved credential | DPAPI decrypted to `credentials/<id>.txt` and `.bin`. |
| `%6` | Unknown type | Raw token saved for manual inspection. |
| `%7` | CNG certificate | Written as DER and PEM. |
| `%8` | CNG certificate request | Written as a CSR. |
| `%9` | CNG private key | MIB1 transport parsed, DPAPI decrypted, written as `.cng` and `.pem`. |

CAPI private keys and export flags are decrypted with the entropy values Windows uses. CNG private properties and private keys use their own entropy values. The kit tries both the standard and the mimikatz SHA1 session-key derivation, with and without the trailing NUL on the entropy, so keys protected by either construction are recovered.

## Output tree

The main tool writes a predictable output tree so you can find each piece of material.

```text
<output-dir>/
├── profile/
│   ├── Protect/<SID>/<guid>
│   ├── Crypto/RSA/<SID>/<id>
│   ├── Crypto/DSS/<SID>/<id>
│   ├── Crypto/Keys/<id>
│   ├── SystemCertificates/My/Certificates/<id>
│   └── SystemCertificates/Request/Certificates/<id>
├── decrypted/
│   ├── keys/<id>.pem
│   ├── keys/<id>.rsa2
│   ├── keys/<id>.dsa
│   ├── keys/<id>.cng
│   ├── keys/<id>.properties
│   ├── keys/<id>.export-flags.txt
│   ├── certificates/<thumbprint>.der
│   ├── certificates/<thumbprint>.pem
│   ├── requests/<id>.csr
│   ├── credentials/<id>.txt
│   └── pfx/<name>.pfx
└── summary.txt
```

The `profile/` tree follows the layout Windows uses under `%APPDATA%\Microsoft\Protect`, `Crypto` and `SystemCertificates`. You can copy it into a Windows profile when you are reproducing a user's certificate and key state. The `decrypted/` tree contains the readable material. The `summary.txt` file is a quick index of the account, SID, key count, certificate count and PFX paths.

When two tokens hold the same RSA key, for example a CAPI `%1` key and a CNG `%9` key, the certificate is paired only once to avoid overwriting the PFX. The corresponding `.pem` key files are still written for both tokens, because each token may be useful on its own.

## Inspecting tokens

The inspector is the fastest way to understand an unfamiliar token. It prints the header fields, the payload size, the SHA1 state and the profile path.

```bash
python helpers/info_about_roaming_token.py --hex '<token-hex>'
python helpers/info_about_roaming_token.py token.bin
python helpers/info_about_roaming_token.py --ldif w.zhang_roaming.ldif
python helpers/info_about_roaming_token.py --ldif w.zhang_roaming.ldif --dump-data tokens
```

The `--dump-data` option writes each token payload to `tokens/type<type>_<identifier>`. A `%0` payload can be passed directly to `extract_masterkey.py`. For `read_account_credentials.py`, pass the full token (header plus payload) as a token file or with `--hex`, because the main tool expects the 132-byte token header.

## Troubleshooting

- **`KRB_AP_ERR_SKEW` or `Clock skew too great`**: see the time skew section, or let the password fallback authenticate through badldap.
- **`invalidCredentials` or `SEC_E_UNSUPPORTED_FUNCTION`**: the domain may have NTLM disabled. Do not use `--ntlm`; password authentication defaults to Kerberos.
- **`KDC_ERR_ETYPE_NOSUPP`**: RC4 is disabled on the domain controller. Supply the account's AES key with `--aes-key` instead of an NT hash.
- **`Could not decrypt the token`**: confirm that the SID and the master key belong to the same account, and that the key was extracted from the matching `%0` token or from the `%9` embedded master key.
- **No PFX is created**: the certificate public key must match the decrypted private key. Inspect `decrypted/keys/*.pem` and `decrypted/certificates/*.pem` and compare the RSA modulus.
- **`--user-sha1` fails**: some master keys are protected with the Protected Users derivation instead of the SHA1 user key. Use `--password` or `--nthash` for those.
- **`no master key found`**: the input may be a decrypted key instead of a master key file, or the LDIF may not contain a `%0` token. Use `info_about_roaming_token.py --ldif` to inspect the input.
- **`A domain is required` or `A user name is required`**: pass `-d` and `-u` explicitly. The live tools cannot guess the bind account from a distinguished name or from a ccache.
- **`dc must be an IP address or a resolvable hostname`**: pass `--host` as a fully qualified domain controller name, or add the name to `/etc/hosts`, or pass `--dns`.
