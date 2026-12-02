import base64
import json
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)

from validate_jwk import b64url_decode


class Ed25519FixtureTest(unittest.TestCase):
    def test_rfc9421_signature_and_encodings(self):
        private = load_pem_private_key(Path("pem/testEd25519.pem").read_bytes(), None)
        public = load_pem_public_key(Path("pem/testEd25519.pub.pem").read_bytes())
        if not isinstance(private, Ed25519PrivateKey) or not isinstance(public, Ed25519PublicKey):
            self.fail("Expected Ed25519 PEM keys")
        private_jwk = json.loads(Path("jwk/testEd25519.json").read_text())
        public_jwk = json.loads(Path("jwk/testEd25519.pub.json").read_text())

        self.assertEqual(private.private_bytes_raw(), b64url_decode(private_jwk.pop("d")))
        self.assertEqual(private_jwk, public_jwk)
        self.assertEqual(public_jwk["kid"], "test-key-ed25519")
        self.assertEqual(
            private.private_bytes_raw(),
            bytes.fromhex(Path("hex/testEd25519.hex").read_text()),
        )
        self.assertEqual(public.public_bytes_raw(), b64url_decode(public_jwk["x"]))
        self.assertEqual(
            public.public_bytes_raw(),
            bytes.fromhex(Path("hex/testEd25519.pub.hex").read_text()),
        )

        # RFC 9421, Appendix B.2.6, with the display line wraps removed.
        signature_base = (
            b'"date": Tue, 20 Apr 2021 02:07:55 GMT\n'
            b'"@method": POST\n'
            b'"@path": /foo\n'
            b'"@authority": example.com\n'
            b'"content-type": application/json\n'
            b'"content-length": 18\n'
            b'"@signature-params": ("date" "@method" "@path" "@authority" '
            b'"content-type" "content-length");created=1618884473;keyid="test-key-ed25519"'
        )
        signature = base64.b64decode(
            "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1"
            "u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw=="
        )
        self.assertEqual(private.sign(signature_base), signature)
        public.verify(signature, signature_base)
