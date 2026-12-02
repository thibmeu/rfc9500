<!-- markdownlint-disable MD013 -->
# Public Key Cryptography Test Keys

![GitHub License](https://img.shields.io/github/license/thibmeu/rfc9500)

[RFC 9500](https://www.rfc-editor.org/rfc/rfc9500.html) proposes a set of standard test keys. This repository provides those keys, the [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) Ed25519 example key, and the [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) ML-DSA example keys in reusable formats.

## Table of Content

* [RSA Keys](#rsa-keys)
* [DLP Keys](#dlp-keys)
* [ECDLP Keys](#ecdlp-keys)
* [Ed25519 Key](#ed25519-key)
* [ML-DSA Keys](#ml-dsa-keys)
* [Security Considerations](#security-considerations)
* [FAQ](#faq)
* [Development](#development)

## RSA Keys

|testRSA1024|||
|--|--|--|
|private|[pem](./pem/testRSA1024.pem)|[jwk](./jwk/testRSA1024.json)|
|public|[pem](./pem/testRSA1024.pub.pem)|[jwk](./jwk/testRSA1024.pub.json)|

|testRSA2048|||
|--|--|--|
|private|[pem](./pem/testRSA2048.pem)|[jwk](./jwk/testRSA2048.json)|
|public|[pem](./pem/testRSA2048.pub.pem)|[jwk](./jwk/testRSA2048.pub.json)|

|testRSA4096|||
|--|--|--|
|private|[pem](./pem/testRSA4096.pem)|[jwk](./jwk/testRSA4096.json)|
|public|[pem](./pem/testRSA4096.pub.pem)|[jwk](./jwk/testRSA4096.pub.json)|

## DLP Keys

|testDLP1024|||
|--|--|--|
|private|[pem](./pem/testDLP1024.pem)|[hex](./hex/testDLP1024.hex)|
|public|[pem](./pem/testDLP1024.pub.pem)|[hex](./hex/testDLP1024.pub.hex)|

|testDLP2048|||
|--|--|--|
|private|[pem](./pem/testDLP2048.pem)|[hex](./hex/testDLP2048.hex)|
|public|[pem](./pem/testDLP2048.pub.pem)|[hex](./hex/testDLP2048.pub.hex)|

|testDLP4096|||
|--|--|--|
|private|[pem](./pem/testDLP4096.pem)|[hex](./hex/testDLP4096.hex)|
|public|[pem](./pem/testDLP4096.pub.pem)|[hex](./hex/testDLP4096.pub.hex)|

## ECDLP Keys

|testECCP256||||
|--|--|--|--|
|private|[pem](./pem/testECCP256.pem)|[hex](./hex/testECCP256.hex)|[jwk](./jwk/testECCP256.json)|
|public|[pem](./pem/testECCP256.pub.pem)|[hex](./hex/testECCP256.pub.hex)|[jwk](./jwk/testECCP256.pub.json)|

|testECCP384||||
|--|--|--|--|
|private|[pem](./pem/testECCP384.pem)|[hex](./hex/testECCP384.hex)|[jwk](./jwk/testECCP384.json)|
|public|[pem](./pem/testECCP384.pub.pem)|[hex](./hex/testECCP384.pub.hex)|[jwk](./jwk/testECCP384.pub.json)|

|testECCP521||||
|--|--|--|--|
|private|[pem](./pem/testECCP521.pem)|[hex](./hex/testECCP521.hex)|[jwk](./jwk/testECCP521.json)|
|public|[pem](./pem/testECCP521.pub.pem)|[hex](./hex/testECCP521.pub.hex)|[jwk](./jwk/testECCP521.pub.json)|

## Ed25519 Key

This is `test-key-ed25519` from [RFC 9421, Appendix B.1.4](https://datatracker.ietf.org/doc/html/rfc9421#appendix-B.1.4), used in the [HTTP Message Signatures example](https://datatracker.ietf.org/doc/html/rfc9421#appendix-B.2.6). The hex files contain the raw 32-byte private seed and public key.

|testEd25519||||
|--|--|--|--|
|private|[pem](./pem/testEd25519.pem)|[hex](./hex/testEd25519.hex)|[jwk](./jwk/testEd25519.json)|
|public|[pem](./pem/testEd25519.pub.pem)|[hex](./hex/testEd25519.pub.hex)|[jwk](./jwk/testEd25519.pub.json)|

## ML-DSA Keys

[FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) defines ML-DSA but does not publish example keys. These fixtures use the seed-format private keys and matching public keys from [RFC 9881, Appendix C](https://www.rfc-editor.org/rfc/rfc9881.html#appendix-C). Private hex files contain the 32-byte seed, not an expanded signing key. Public hex files contain the raw FIPS 204 public key, not the DER wrapper.

|Parameter set|Private key|Public key|
|--|--|--|
|ML-DSA-44|[pem](./pem/testMLDSA44.pem), [hex](./hex/testMLDSA44.hex)|[pem](./pem/testMLDSA44.pub.pem), [hex](./hex/testMLDSA44.pub.hex)|
|ML-DSA-65|[pem](./pem/testMLDSA65.pem), [hex](./hex/testMLDSA65.hex)|[pem](./pem/testMLDSA65.pub.pem), [hex](./hex/testMLDSA65.pub.hex)|
|ML-DSA-87|[pem](./pem/testMLDSA87.pem), [hex](./hex/testMLDSA87.hex)|[pem](./pem/testMLDSA87.pub.pem), [hex](./hex/testMLDSA87.pub.hex)|

## Security considerations

This software has not been audited. Please use at your sole discretion. With this in mind, dee security relies on the following:

* The private keys are public test material from RFC 9500, RFC 9421, and RFC 9881. Never use them to protect real data.

## FAQ

### Should I use this in production

**NO**. At the same time, this repository might allow you to detect such usages.

### How do I get a test certificate

For local development, have a look at [mkcert](https://github.com/FiloSottile/mkcert).
If you want to generate a fresh certificate with one of the RFC provided test key, use the following

```bash
# Select a PEM formated key in this repository
KEY=./pem/testRSA1024.pem
# Generate a Certificate Signing Request
openssl req -new -key "${KEY}"  -out example_test.csr
# Generate the associated certificate
openssl x509 -req -in example_test.csr -signkey ./pem/testRSA1024.pem -out example_test.crt
```

## Development

### Requirements

* [bash](https://www.gnu.org/software/bash/)
* [OpenSSL](https://www.openssl.org/)

### Run

[generate.sh](./scripts/generate.sh) derives the RFC 9500 fixtures from their private PEM keys. The Ed25519 and ML-DSA fixtures are kept separately as static examples.

```bash
./scripts/generate.sh
```
