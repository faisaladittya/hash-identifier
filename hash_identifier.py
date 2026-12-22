"""Hash Identifier — educational, defender-focused.

Guesses which hash algorithm a value *looks like*, using only its
length, character set and known prefixes. This is a format guess,
never proof: several algorithms share the same shape, and this tool
never cracks, reverses or looks up a hash. Nothing leaves your device.

Usage:
    python3 hash_identifier.py 5d41402abc4b2a76b9719d911017c592
    python3 hash_identifier.py            # asks for a value
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field

# Hex digest length -> algorithms that commonly produce that shape.
HEX_LENGTHS = {
    8: ["CRC32 (checksum, not a password hash)"],
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b-512"],
}

# Recognisable prefixes used by password-hashing formats.
PREFIXES = [
    (r"^\$2[aby]\$\d{2}\$", "bcrypt"),
    (r"^\$argon2(id|i|d)\$", "Argon2"),
    (r"^\$1\$", "md5crypt (Unix crypt)"),
    (r"^\$5\$", "sha256crypt (Unix crypt)"),
    (r"^\$6\$", "sha512crypt (Unix crypt)"),
    (r"^\$7\$", "scrypt (Unix crypt)"),
    (r"^\$pbkdf2[-_]", "PBKDF2"),
    (r"^\*[0-9A-Fa-f]{40}$", "MySQL 4.1+ password hash (SHA-1 based)"),
]

NOTE_EN = ("This is a guess from the format only — not proof. "
           "Different algorithms can produce identical-looking values.")
NOTE_BN = ("এটা শুধু format দেখে অনুমান — প্রমাণ নয়। "
           "আলাদা algorithm-এর hash দেখতে একই রকম হতে পারে।")


@dataclass
class Report:
    value: str
    length: int
    candidates: list[str] = field(default_factory=list)
    reason_en: str = ""
    reason_bn: str = ""


def identify_hash(raw: str) -> Report:
    value = raw.strip()
    if not value:
        return Report(value, 0, [], "No value given.", "কোনো value দেওয়া হয়নি।")

    for pattern, name in PREFIXES:
        if re.search(pattern, value):
            return Report(value, len(value), [name],
                          f"The prefix is the known marker for {name}.",
                          f"শুরুর চিহ্নটা {name}-এর পরিচিত marker।")

    if re.fullmatch(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", value):
        return Report(value, len(value), ["JWT (JSON Web Token) — not a hash"],
                      "Three base64url parts separated by dots, starting with eyJ.",
                      "Dot দিয়ে ভাগ করা তিনটি base64url অংশ, শুরুতে eyJ।")

    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value):
        return Report(value, len(value), ["UUID — an ID, not a hash"],
                      "The 8-4-4-4-12 hex group shape of a UUID.",
                      "UUID-এর পরিচিত 8-4-4-4-12 hex আকার।")

    if re.fullmatch(r"[0-9a-fA-F]+", value):
        names = HEX_LENGTHS.get(len(value), [])
        if names:
            return Report(value, len(value), names,
                          f"{len(value)} hex characters = {len(value) * 4} bits.",
                          f"{len(value)}টি hex অক্ষর = {len(value) * 4} bit।")
        return Report(value, len(value), [],
                      f"Hex, but {len(value)} characters matches no common digest length.",
                      f"Hex, কিন্তু {len(value)} অক্ষর কোনো পরিচিত digest-এর দৈর্ঘ্য নয়।")

    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value) and len(value) % 4 == 0:
        return Report(value, len(value), ["Possibly base64-encoded data"],
                      "Base64 characters with padding shape; decode first, then re-check.",
                      "Base64 আকারের লেখা; আগে decode করে আবার যাচাই করুন।")

    return Report(value, len(value), [],
                  "No known hash format matches this shape.",
                  "এই আকারের কোনো পরিচিত hash format মেলেনি।")


def main(argv: list[str]) -> int:
    value = argv[1] if len(argv) > 1 else input("Hash value: ")
    r = identify_hash(value)
    print(f"\nLength    : {r.length} characters")
    if r.candidates:
        print("Looks like:")
        for name in r.candidates:
            print(f"  - {name}")
    else:
        print("Looks like: unknown")
    print(f"Why       : {r.reason_en}")
    print(f"কেন       : {r.reason_bn}")
    print(f"Note      : {NOTE_EN}")
    print(f"নোট       : {NOTE_BN}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
