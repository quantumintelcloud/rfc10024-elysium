# Quantum Super Intelligence on Elysium

The protocol core behind [Quantum Super Intelligence](https://quantumintel.cloud): X25519MLKEM768 reader keys and sealed
envelopes on Elysium (chain 99901), built on the hybrid key agreement of
[RFC 10024](https://www.rfc-editor.org/info/rfc10024).

This repository holds the parts other people need to check or reuse the profile: the hybrid group, the sealed envelope
format, the contract and their tests. The website itself (pages, styles, the handshake board, the TLS 1.3 client, the
quantum security dashboard and the in-browser key store) is not published here.

RFC 10024 is an IETF Proposed Standard. This is an independent implementation; it is not affiliated with or endorsed
by the IETF, the RFC Editor or the RFC's authors.

## $QINTEL

The coin of Quantum Super Intelligence on Elysium.

| | |
| --- | --- |
| Contract address | `0x65c5C25E1ea87314E3a0F54Cb50ded8901D6803b` |
| Trade | [montramarkets.xyz](https://montramarkets.xyz/token/0x65c5c25e1ea87314e3a0f54cb50ded8901d6803b) |
| Site | [quantumintel.cloud](https://quantumintel.cloud) |
| X | [@UseQuantumIntel](https://x.com/UseQuantumIntel) |

## What is here

| Path | What it is |
| --- | --- |
| `pq/hybrid.js` | The X25519MLKEM768 group of RFC 10024 Section 4, byte for byte: key generation, encapsulation, decapsulation, with the Section 4.2 encapsulation key and ciphertext checks and the Section 4.3 all-zero X25519 check. |
| `pq/seal.js` | The Elysium seal profile: a transcript-bound HKDF that turns the hybrid secret into an AES-256-GCM key, and the envelope format. |
| `vendor/noble-pq.js` | A bundle of [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum), @noble/curves, @noble/hashes and @noble/ciphers (MIT, Paul Miller). |
| `contracts/src/Rfc10024.sol` | The on-chain directory of reader keys and the post box for envelopes. No owner, no fee, no pause, no upgrade. |
| `contracts/src/lens/QuantumLens.sol` | A read-only helper, never deployed: run in `eth_call`, it returns balances and code sizes for many accounts at once. |
| `test/pq.mjs`, `contracts/test/` | Unit tests for the hybrid and the profile, and contract tests with fuzzing. |

## The sizes

| Item | Bytes |
| --- | --- |
| Client share (reader key): ML-KEM-768 encapsulation key, then X25519 public share | 1184 + 32 = 1216 |
| Server share: ML-KEM-768 ciphertext, then X25519 public share | 1088 + 32 = 1120 |
| Shared secret: ML-KEM-768 secret, then X25519 secret | 32 + 32 = 64 |
| Envelope: version byte, server share, sealed body | 1 + 1120 + body |
| Envelope bounds enforced on chain | 1201 to 5233 |

## The seal profile

RFC 10024 defines key agreement inside TLS 1.3, and its analysis leans on the TLS transcript. An envelope has no
handshake, so the profile builds its own transcript and uses it as the HKDF salt:

```
th   = SHA-256( "RFC10024-ELYSIUM-SEAL-V1" || chainId (8) || contract (20) || to (20) || from (20)
                || keyVersion (4) || client share (1216) || server share (1120) )
prk  = HKDF-Extract(salt = th, IKM = ML-KEM secret (32) || X25519 secret (32))
key  = HKDF-Expand(prk, "rfc10024 elysium aead key", 32)
body = text length (2) || UTF-8 text || zero padding to a multiple of 64 bytes
envelope = 0x01 || server share || AES-256-GCM(key, nonce = 12 zero bytes, aad = th).seal(body)
```

Every envelope uses a fresh ML-KEM encapsulation and a fresh X25519 scalar, so each AEAD key is used once. Binding the
chain, the contract, both addresses, the key version and both shares means an envelope copied anywhere else does not
open.

## The contract

Live on Elysium since block 16,200,775, with an exact match on [Sourcify](https://repo.sourcify.dev/99901/0x254F8D3BaE3dD4f5eb229ebD415c76C82B94E11F).

`Rfc10024` keeps a hash of each wallet's live share and emits the share itself in `KeyPublished`; senders read it back
from the log and check it against the hash. `seal(to, keyVersion, envelope)` checks the envelope bounds and the key
version, forwards any HYPE to the recipient and emits `Sealed`. Readers find their envelopes in the logs and open them
in the browser.

Every transaction on Elysium is still authorised by a classical secp256k1 signature. The contract protects what an
envelope says, not who may send one.

## Run the tests

```
node test/pq.mjs
```

```
cd contracts
forge install foundry-rs/forge-std --no-git
forge test
```

Node 20 or later. Foundry with solc 0.8.28.

## License

MIT. See `LICENSE`. The vendor bundle carries its own MIT license in `vendor/noble.LICENSE`.

© 2026 Elysium Builders Camp
