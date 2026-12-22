# 🔎 Hash Identifier

A small educational tool that guesses **which hash algorithm a value looks
like** — from its length, character set and known prefixes only. Built to
help learners recognise what they are looking at when defending systems.

Everything runs **locally**. Nothing is stored, sent, cracked or looked up.

> ⚠️ **Format guess, not proof.** MD5 and NTLM, for example, are both 32 hex
> characters. This tool tells you what a value *could* be, never what it
> certainly is, and it never tries to reverse a hash.

## What it recognises

- **Hex digests** by length: MD5/NTLM (32), SHA-1 (40), SHA-224 (56),
  SHA-256 (64), SHA-384 (96), SHA-512 (128), CRC32 (8)
- **Password-hash prefixes**: bcrypt (`$2b$`), Argon2 (`$argon2id$`),
  Unix crypt (`$1$`, `$5$`, `$6$`, `$7$`), PBKDF2, MySQL 4.1+
- **Not hashes**: JWTs and UUIDs, which beginners often confuse with hashes
- **Base64-looking** values, with a hint to decode first
- Verdict explained in **English and Bengali**

## Two ways to use it

### 1. Browser demo (no install)

Open `index.html` in any browser and paste a value. Works on phone and
computer, fully offline.

### 2. Python CLI

```bash
python3 hash_identifier.py 5d41402abc4b2a76b9719d911017c592
```

Example output:

```text
Length    : 32 characters
Looks like:
  - MD5
  - NTLM
  - MD4
Why       : 32 hex characters = 128 bits.
কেন       : 32টি hex অক্ষর = 128 bit।
Note      : This is a guess from the format only — not proof. ...
```

## Tests

```bash
python3 -m unittest test_hash_identifier -v
```

## What I learned

- A hash's **shape is not its identity** — length narrows the options, it
  does not prove the algorithm.
- Modern password hashing (bcrypt, Argon2) carries its settings in a
  **prefix**, which is why those are easy to recognise.
- Fast hashes (MD5, SHA-1) are fine for checksums but **wrong for
  passwords**; slow, salted ones (bcrypt, Argon2) are the safe choice.

## Safety note

This is a **defensive learning tool**. It only reads the format of a value
you paste — it never cracks, reverses, or sends hashes anywhere.
