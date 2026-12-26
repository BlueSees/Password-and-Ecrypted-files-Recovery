# office97-key-recovery

Decrypt legacy Office 97 (`.doc` / `.xls`, RC4) documents when you have the
password **or** the 5-byte intermediate key material recovered by
[hashcat mode 9710](https://hashcat.net/hashcat/). Built for casework where
the goal is a verified, documented decryption of an exhibit — not a black box.

## The algorithm (as implemented)

Office 97 RC4 key schedule:

```
h0           = MD5(password UTF-16LE)[:5]
intermediate = MD5((h0 + salt) × 16)[:5]          # <- what hashcat -m 9710 recovers
verifier check: RC4-decrypt verifier||verifierHash as ONE continuous stream,
                then MD5(plain verifier) == plain verifierHash
block key    = MD5(intermediate + LE32(block_index))[:16]
data         = RC4(block key) per 512-byte block of the WordDocument stream
```

The FIB (File Information Block) is parsed to locate the encrypted region:
`wIdent == 0xA5EC`, flags word at 0x0A (bit 0x0200 selects 1Table vs 0Table),
`fcMin`/`fcMac` at 0x18. The encryption header carries version, salt,
verifier and verifierHash.

## Usage

```bash
pip install olefile

# decrypt with a known password
python3 decrypt_with_key.py exhibit.doc --password "hunter2" --out plain.bin

# decrypt with the 5-byte intermediate recovered by hashcat
python3 decrypt_with_key.py exhibit.doc --intermediate c647726d12 --out plain.bin

# verify only (no decryption written)
python3 decrypt_with_key.py exhibit.doc --password "hunter2" --verify-only

# algorithm self-test (synthetic round-trip, no files needed)
python3 decrypt_with_key.py --selftest
```

### Companion hashcat workflow

```bash
# extract the office hash, then attack mode 9710 (oldoffice $1, RC4)
hashcat -m 9710 -a 3 exhibit.hash ?a?a?a?a?a?a
# the potfile entry gives the password; recompute the intermediate with:
python3 decrypt_with_key.py exhibit.doc --password "<recovered>" --verify-only
```

The verifier check is the evidential anchor: a wrong intermediate or password
fails the verifier long before any plaintext is trusted.

## Requirements

Python 3.8+, `olefile` (for OLE container parsing). RC4 implemented inline —
no other crypto dependency.

## Notes


