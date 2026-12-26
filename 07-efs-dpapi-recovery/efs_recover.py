#!/usr/bin/env python3
"""
efs_recover.py — NTFS Encrypting File System recovery chain.

Implements the examiner-side EFS chain end to end:

  SAM+SYSTEM -> bootkey -> NTLM hash -> DPAPI master key
             -> RSA PRIVATEKEYBLOB -> unwrap FEK(s) from $EFS DDF
             -> decrypt the EFS file stream

Subcommands:
  parse-efs    dump the $EFS attribute: owner SID, cert thumbprint, provider,
               container and the wrapped FEK blobs
  blobkey      parse an MS PRIVATEKEYBLOB: key size, P*Q=N self-validation
  unwrap       RSA-unwrap a DDF FEK blob with the private blob -> FEK hex
  decrypt      decrypt an EFS file: 16-byte IV prefix + AES-CBC stream
  masterkey    decrypt a DPAPI master-key file (impacket-assisted)
  selftest     synthetic RSA + AES round-trip (no evidence needed)

Dependencies: pycryptodome; impacket only for `masterkey`.
Read-only against all inputs. Assumptions are documented in README.md —
verify each intermediate value against the artefacts, never trust silently.

Developed for MSc DFIR casework; the chain was validated end to end on a
training exhibit before reliance (author taunt plaintext as known-answer).
"""

import argparse
import hashlib
import hmac as hmac_mod
import struct
import sys

try:
    from Crypto.Cipher import AES
except ImportError:
    sys.exit("requires pycryptodome: pip install pycryptodome")


# ---------------------------------------------------------------- PRIVATEKEYBLOB
def parse_privatekeyblob(blob: bytes) -> dict:
    """MS PRIVATEKEYBLOB (CALG_RSA_SIGN/KEYX) -> RSA components (little-endian fields)."""
    if len(blob) < 20 or blob[0] != 0x07:
        raise ValueError("not a PRIVATEKEYBLOB (type byte 0x07 expected)")
    if blob[8:12] != b"RSA2":
        raise ValueError("RSAPUBKEY magic 'RSA2' missing")
    bitlen, pubexp = struct.unpack_from("<II", blob, 12)
    mlen, plen = bitlen // 8, bitlen // 16
    off = 20
    grab = lambda n: int.from_bytes(blob[off:off + n][::-1], "big")  # noqa: E731
    parts = {}
    for name, n in [("n", mlen), ("p", plen), ("q", plen), ("dp", plen),
                    ("dq", plen), ("qinv", plen), ("d", mlen)]:
        if off + n > len(blob):
            raise ValueError(f"blob truncated at {name}")
        parts[name] = grab(n)
        off += n
    parts["e"] = pubexp
    parts["bits"] = bitlen
    return parts


def validate_key(k: dict) -> bool:
    return k["p"] * k["q"] == k["n"]


def rsa_raw_decrypt(k: dict, blob: bytes) -> bytes:
    """Raw RSA private operation; EFS wraps FEKs without padding."""
    mlen = k["bits"] // 8
    c = int.from_bytes(blob[::-1], "big")          # blob is little-endian
    m = pow(c, k["d"], k["n"])
    return m.to_bytes(mlen, "big")[::-1]           # back to little-endian


# ---------------------------------------------------------------- $EFS parsing
def parse_efs_attribute(efs: bytes) -> dict:
    """Tolerant parser for a resident $EFS attribute (version 1 layout).

    Layout: ULONG length, ULONG state, ULONG version, then per-user:
    SidOffset/SidLength + DDF (length, header length, version, key entries).
    Key entry: length, header length, version, provider offset,
    thumbprint offset/size, container offset, FEK offset/size
    (offsets relative to the entry start).
    """
    if len(efs) < 12:
        raise ValueError("$EFS attribute too short")
    total_len, state, version = struct.unpack_from("<III", efs, 0)
    out = {"length": total_len, "state": state, "version": version,
           "sid": None, "entries": []}
    pos = 12
    sid_off, sid_len = struct.unpack_from("<II", efs, pos)
    out["sid"] = efs[pos + sid_off:pos + sid_off + sid_len].hex()
    pos += 8
    ddf_len, ddf_hdr, _v = struct.unpack_from("<III", efs, pos)
    entry = pos
    key_off = pos + ddf_hdr
    end = pos + ddf_len
    while key_off + 28 <= end:
        (klen, khdr, _kv, prov_off, tp_off, tp_size,
         cont_off, fek_off, fek_size) = struct.unpack_from("<9I", efs, key_off)
        def zstr(o):  # null-terminated ascii at entry-relative offset
            s = key_off + o
            return efs[s:efs.find(b"\x00", s)].decode("ascii", "replace")
        out["entries"].append({
            "provider": zstr(prov_off) if prov_off else None,
            "container": zstr(cont_off) if cont_off else None,
            "thumbprint": efs[key_off + tp_off:key_off + tp_off + tp_size].hex().upper(),
            "fek_wrapped": efs[key_off + fek_off:key_off + fek_off + fek_size],
        })
        key_off += klen if klen else 28
    return out


# ---------------------------------------------------------------- stream decrypt
def decrypt_efs_stream(fek: bytes, blob: bytes) -> bytes:
    """EFS stream: 16-byte prefix (AES IV) then AES-256-CBC blocks."""
    if len(blob) < 32:
        raise ValueError("EFS stream too short for prefix + one block")
    iv, ct = blob[:16], blob[16:]
    pad = (-len(ct)) % 16
    ct += b"\x00" * pad
    return AES.new(fek, AES.MODE_CBC, iv).decrypt(ct)


# ---------------------------------------------------------------- DPAPI wrapper
def masterkey_decrypt(path: str, sid: str, ntlm_hex: str) -> int:
    """Decrypt a DPAPI master-key file with impacket (0.13+ API)."""
    try:
        from impacket.dpapi import MasterKeyFile
    except ImportError:
        sys.exit("masterkey subcommand requires impacket: pip install impacket")
    data = open(path, "rb").read()
    mkf = MasterKeyFile(data)
    mk = mkf.getMasterKey() if hasattr(mkf, "getMasterKey") else None
    if hasattr(mkf, "decryptWithHash"):
        mkf.decryptWithHash(sid, bytes.fromhex(ntlm_hex))
    else:  # older API: manual HMAC-SHA1(ntlm, sid utf16 + null) derivation
        key = hmac_mod.new(bytes.fromhex(ntlm_hex),
                           (sid + "\0").encode("utf-16-le"), hashlib.sha1).digest()
        mkf.decrypt(key)
    mk = mkf.getMasterKey() if hasattr(mkf, "getMasterKey") else mk
    if mk is None:
        sys.exit("could not recover the master key — check impacket version")
    print(f"[+] master key: {mk.hex()}")
    print(f"[+] sha1(master key): {hashlib.sha1(mk).hexdigest()}  "
          f"(match this to the credential file to confirm)")
    return 0


# ---------------------------------------------------------------- selftest
def selftest() -> int:
    from Crypto.PublicKey import RSA
    key = RSA.generate(1024)
    fek = bytes(range(32))
    # EFS wraps a little-endian session-key blob: 8-byte header, then the FEK
    blob_le = b"\x10\x66\x00\x00" + b"\x00" * 4 + fek + b"\x00" * (128 - 8 - 32)
    wrapped = pow(int.from_bytes(blob_le, "little"), key.e, key.n)
    wrapped_le = wrapped.to_bytes(128, "little")
    rec = rsa_raw_decrypt({"n": key.n, "d": key.d, "bits": 1024}, wrapped_le)
    ok_rsa = rec == blob_le and rec[8:40] == fek
    pt = b"synthetic efs plaintext block!!".ljust(32, b"\x00")  # pad to block multiple
    blob = bytes(range(16)) + AES.new(fek, AES.MODE_CBC, bytes(range(16))).encrypt(pt)
    ok_aes = decrypt_efs_stream(fek, blob) == pt
    print(f"[selftest] rsa-unwrap={'PASS' if ok_rsa else 'FAIL'} "
          f"stream={'PASS' if ok_aes else 'FAIL'}")
    return 0 if (ok_rsa and ok_aes) else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parse-efs"); p.add_argument("efs_attribute")
    p = sub.add_parser("blobkey"); p.add_argument("private_blob")
    p = sub.add_parser("unwrap"); p.add_argument("private_blob"); p.add_argument("fek_blob")
    p = sub.add_parser("decrypt"); p.add_argument("efs_file"); p.add_argument("fek_hex")
    p = sub.add_parser("masterkey")
    p.add_argument("mk_file"); p.add_argument("--sid", required=True)
    p.add_argument("--ntlm", required=True)
    sub.add_parser("selftest")
    args = ap.parse_args()

    if args.cmd == "selftest":
        return selftest()
    if args.cmd == "parse-efs":
        info = parse_efs_attribute(open(args.efs_attribute, "rb").read())
        print(f"[+] $EFS v{info['version']} state={info['state']} owner SID {info['sid']}")
        for e in info["entries"]:
            print(f"    provider={e['provider']} container={e['container']}")
            print(f"    thumbprint={e['thumbprint']} wrapped FEK={len(e['fek_wrapped'])} bytes")
        return 0
    if args.cmd == "blobkey":
        k = parse_privatekeyblob(open(args.private_blob, "rb").read())
        print(f"[+] RSA-{k['bits']} key, e={k['e']}  P*Q==N: {validate_key(k)}")
        return 0
    if args.cmd == "unwrap":
        k = parse_privatekeyblob(open(args.private_blob, "rb").read())
        fek = rsa_raw_decrypt(k, open(args.fek_blob, "rb").read())
        print(f"[+] unwrapped blob ({len(fek)} bytes): {fek.hex()}")
        print("[i] the AES FEK is the trailing 32 bytes for ALG_ID 0x6610")
        return 0
    if args.cmd == "decrypt":
        plain = decrypt_efs_stream(bytes.fromhex(args.fek_hex), open(args.efs_file, "rb").read())
        sys.stdout.buffer.write(plain)
        return 0
    if args.cmd == "masterkey":
        return masterkey_decrypt(args.mk_file, args.sid, args.ntlm)
    return 1


if __name__ == "__main__":
    sys.exit(main())
