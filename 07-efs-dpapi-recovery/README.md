# efs-dpapi-recovery

Offline recovery pipeline for Windows EFS-encrypted files, from forensic-image
artefacts to plaintext: SAM/SYSTEM → bootkey → NTLM → DPAPI master key →
RSA private key blob → wrapped FEK → decrypted stream.

## The chain

```
SAM + SYSTEM hives ──► bootkey ──► user NTLM hash
NTLM + SID ──► DPAPI master key (HMAC-SHA1 derivation)
master key ──► RSA PRIVATEKEYBLOB from the user's Protect/…/Crypto store
PRIVATEKEYBLOB ──► raw RSA unwrap of the $EFS attribute's wrapped FEK
FEK (AES-256, ALG_ID 0x6610) ──► stream decrypt: 16-byte IV prefix + AES-256-CBC
```

Every stage validates before the next is trusted: the RSA blob is checked
with `P × Q == N`, and the master key is confirmed against its credential
file's SHA-1 before use.

## Commands

```bash
pip install pycryptodome impacket

python3 efs_recover.py parse-efs <efs_attribute.bin>          # dump $EFS: SID, thumbprints, wrapped FEKs
python3 efs_recover.py blobkey  <private_blob.bin>            # parse/validate an RSA PRIVATEKEYBLOB
python3 efs_recover.py unwrap   <private_blob.bin> <fek.bin>  # raw-RSA unwrap of a wrapped FEK
python3 efs_recover.py decrypt  <efs_file> <fek_hex>          # stream-decrypt with a recovered FEK
python3 efs_recover.py masterkey <mk_file> --sid S-1-5-21-… --ntlm <hex>
python3 efs_recover.py selftest                               # synthetic RSA-wrap + stream round-trip
```

For the bootkey/NTLM stage itself, use your established hive tools
(`secretsdump.py -sam SAM -system SYSTEM LOCAL`, or mimikatz offline); this
tool picks up from the NTLM hash onward.

## Scope and limits

- Covers the Windows XP/Vista-era EFS layout (AES-256 FEKs, RSA-1024 user
  keys) encountered in legacy casework; newer configurations (DPAPI-NG,
  per-file EFS certificates from smart cards) are out of scope.
- The DDF/$EFS parser is deliberately tolerant: it walks the structure it can
  prove and reports what it skips.
- Raw RSA unwrap assumes the classic unpadded EFS session-key blob.

## Requirements

Python 3.8+, `pycryptodome`, `impacket` (0.13+ for the DPAPI master-key API).

## Notes

Developed for MSc Digital Forensics casework. AI-assisted development; each
stage's output cross-validated (P×Q==N key check, master-key SHA-1 match,
plaintext sanity) before the next stage ran.
