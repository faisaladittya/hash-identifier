import hashlib
import unittest

from hash_identifier import identify_hash


class TestHashIdentifier(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(identify_hash("  ").candidates, [])

    def test_md5_shape(self):
        r = identify_hash(hashlib.md5(b"hello").hexdigest())
        self.assertIn("MD5", r.candidates)
        self.assertEqual(r.length, 32)

    def test_sha1_shape(self):
        r = identify_hash(hashlib.sha1(b"hello").hexdigest())
        self.assertIn("SHA-1", r.candidates)

    def test_sha256_shape(self):
        r = identify_hash(hashlib.sha256(b"hello").hexdigest())
        self.assertIn("SHA-256", r.candidates)

    def test_sha512_shape(self):
        r = identify_hash(hashlib.sha512(b"hello").hexdigest())
        self.assertIn("SHA-512", r.candidates)

    def test_uppercase_hex_still_matches(self):
        r = identify_hash(hashlib.md5(b"hello").hexdigest().upper())
        self.assertIn("MD5", r.candidates)

    def test_bcrypt_prefix(self):
        fake = "$2b$12$" + "a" * 53
        self.assertEqual(identify_hash(fake).candidates, ["bcrypt"])

    def test_argon2_prefix(self):
        r = identify_hash("$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA")
        self.assertEqual(r.candidates, ["Argon2"])

    def test_jwt_is_not_a_hash(self):
        r = identify_hash("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart")
        self.assertIn("not a hash", r.candidates[0])

    def test_uuid_is_not_a_hash(self):
        r = identify_hash("123e4567-e89b-12d3-a456-426614174000")
        self.assertIn("UUID", r.candidates[0])

    def test_unknown_hex_length(self):
        self.assertEqual(identify_hash("abcd1234ef").candidates, [])

    def test_plain_word_unknown(self):
        self.assertEqual(identify_hash("hello world!").candidates, [])


if __name__ == "__main__":
    unittest.main()
