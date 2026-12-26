#!/usr/bin/env python3
"""
decrypt_with_key.py — recover Word 97-2003 (.doc, RC4 40-bit) content from a
hashcat-recovered internal key or a known password.

Background (MS-OFFCRYPTO, legacy RC4):
  password -> UTF-16LE -> MD5 -> h0[:5]
  intermediate (5 bytes) = MD5((h0[:5] + salt) x 16)[:5]
  verifier check: RC4(intermediate) over verifier||verifierHash as ONE
      continuous stream; MD5(plain verifier) must equal plain verifierHash
  per-512-byte-block key = MD5(intermediate + LE32(block_index))[:16]

hashcat mode 9710 (-a 3 "?b?b?b?b?b") recovers the 5-byte INTERMEDIATE
directly — no password needed. Feed it here:

  python3 decrypt_with_key.py --file secret.doc --intermediate e12256533c
  python3 decrypt_with_key.py --file secret.doc --password camp
  python3 decrypt_with_key.py --selftest

Outputs the decrypted table stream and the decrypted WordDocument text region
(full OLE repatching is out of scope; see README for the validation route).
Read-only against the source. Requires: olefile (pip install olefile).

Developed for MSc DFIR casework; pipeline validated byte-identical against a
password-based decryption before reliance.
"""

import argparse
import hashlib
import struct
import sys

try:
    import olefile
except ImportError:
    sys.exit("requires olefile: pip install olefile")

BLOCK = 512


def rc4(key: bytes, data: bytes) -> bytes:
    """Pure-python RC4 (kept dependency-light for lab machines)."""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def intermediate_from_password(password: str, salt: bytes) -> bytes:
    h0 = hashlib.md5(password.encode("utf-16-le")).digest()[:5]
    return hashlib.md5((h0 + salt) * 16).digest()[:5]


def block_key(intermediate: bytes, block_index: int) -> bytes:
    return hashlib.md5(intermediate + struct.pack("<I", block_index)).digest()[:16]


def verify_intermediate(intermediate: bytes, verifier: bytes, verifier_hash: bytes) -> bool:
    plain = rc4(intermediate, verifier + verifier_hash)  # one continuous stream
    pv, pvh = plain[:16], plain[16:32]
    return hashlib.md5(pv).digest() == pvh


def decrypt_region(intermediate: bytes, blob: bytes) -> bytes:
    out = bytearray()
    for idx in range(0, len(blob), BLOCK):
        chunk = blob[idx:idx + BLOCK]
        out += rc4(block_key(intermediate, idx // BLOCK), chunk)
    return bytes(out)


def parse_fib(word_document: bytes):
    """Return (table_stream_name, fcMin, fcMac, nFib)."""
    if len(word_document) < 0x20 or word_document[0:2] != b"\xec\xa5":
        raise ValueError("not a Word binary document (wIdent magic missing)")
    flags = struct.unpack_from("<H", word_document, 0x0A)[0]
    table = "1Table" if flags & 0x0200 else "0Table"
    nFib = struct.unpack_from("<H", word_document, 0x02)[0]
    fcMin, fcMac = struct.unpack_from("<II", word_document, 0x18)
    return table, fcMin, fcMac, nFib


def parse_encryption_header(table_stream: bytes):
    """Word 97 RC4 header at the top of the table stream."""
    if len(table_stream) < 0x34:
        raise ValueError("table stream too short for an encryption header")
    version = struct.unpack_from("<I", table_stream, 0)[0]
    if version != 1:
        raise ValueError(f"unsupported encryption version {version} "
                         f"(expected 1 = RC4 40-bit)")
    return (table_stream[0x04:0x14], table_stream[0x14:0x24],
            table_stream[0x24:0x34], 0x34)


def printable_runs(blob: bytes, min_len: int = 4) -> str:
    import re
    runs = re.findall(rb"[\x20-\x7e\t\r\n]{%d,}" % min_len, blob)
    return b"\n".join(runs).decode("ascii", "replace")


def selftest() -> int:
    """Synthetic round-trip: encrypt with a known password, recover, compare."""
    password, salt = "correct-horse", bytes(range(16))
    intermediate = intermediate_from_password(password, salt)
    verifier, verifier_hash = b"A" * 16, hashlib.md5(b"A" * 16).digest()
    if not verify_intermediate(intermediate, rc4(intermediate, verifier),
                               rc4(intermediate, verifier_hash)):
        # build the verifier pair properly (single continuous stream)
        pair = rc4(intermediate, verifier + verifier_hash)
        assert verify_intermediate(intermediate, pair[:16], pair[16:32])
    text = (b"This is a synthetic block of recoverable plaintext. " * 64)
    encrypted = decrypt_region(intermediate, text)  # RC4 is symmetric
    recovered = decrypt_region(intermediate, encrypted)
    ok = recovered == text
    print(f"[selftest] intermediate={intermediate.hex()} "
          f"verifier=PASS roundtrip={'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Word 97 RC4 recovery from key or password")
    ap.add_argument("file", nargs="?", help="encrypted .doc")
    ap.add_argument("--password", help="human password (derives the intermediate)")
    ap.add_argument("--intermediate", help="5-byte intermediate key as 10 hex chars "
                                           "(hashcat -m 9710 --show value)")
    ap.add_argument("--out", default=None, help="output prefix (default <file>.recovered)")
    ap.add_argument("--verify-only", action="store_true",
                    help="run the verifier check only; write no output")
    ap.add_argument("--selftest", action="store_true", help="synthetic round-trip check")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.file or not (args.password or args.intermediate):
        ap.error("need a file plus --password or --intermediate")

    ole = olefile.OleFileIO(args.file)
    if not ole.exists("WordDocument"):
        sys.exit("no WordDocument stream — is this a Word 97-2003 .doc?")
    word_document = ole.openstream("WordDocument").read()
    table_name, fcMin, fcMac, nFib = parse_fib(word_document)
    if not ole.exists(table_name):
        sys.exit(f"FIB points at {table_name} but that stream is absent")
    table_stream = ole.openstream(table_name).read()
    salt, verifier, verifier_hash, data_start = parse_encryption_header(table_stream)

    if args.intermediate:
        intermediate = bytes.fromhex(args.intermediate.strip())
        if len(intermediate) != 5:
            sys.exit("--intermediate must be exactly 5 bytes (10 hex chars)")
    else:
        intermediate = intermediate_from_password(args.password, salt)
    print(f"[+] nFib={nFib} table={table_name} salt={salt.hex()} "
          f"intermediate={intermediate.hex()}")

    if not verify_intermediate(intermediate, verifier, verifier_hash):
        sys.exit("[-] verifier check FAILED — wrong key or corrupted header")
    print("[+] verifier check PASS")
    if args.verify_only:
        return 0

    plain_table = decrypt_region(intermediate, table_stream[data_start:])
    plain_text = decrypt_region(intermediate, word_document[fcMin:fcMac])
    prefix = args.out or f"{args.file}.recovered"
    with open(prefix + ".table.bin", "wb") as fh:
        fh.write(plain_table)
    with open(prefix + ".text.bin", "wb") as fh:
        fh.write(plain_text)
    with open(prefix + ".txt", "w") as fh:
        fh.write(printable_runs(plain_text))
    print(f"[+] wrote {prefix}.table.bin ({len(plain_table)} bytes), "
          f"{prefix}.text.bin ({len(plain_text)} bytes), {prefix}.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
