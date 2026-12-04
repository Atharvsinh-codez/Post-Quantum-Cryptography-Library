# Learn post-quantum cryptography

A hands-on introduction for students, self-taught developers, and anyone who wants to understand what "post-quantum" means instead of just installing a package.

You need to know a little Python or JavaScript. You do not need to know quantum physics or advanced math. Every lab below runs on your laptop in a few seconds, with real algorithms.

> pqckit is a learning-friendly tool, and it is also version 0.1.0 without an independent audit. Learn with it freely. Read [security.md](security.md) before you protect real data with it.

## Contents

- [The problem in five minutes](#the-problem-in-five-minutes)
- [The words you will meet](#the-words-you-will-meet)
- [Set up](#set-up)
- [Lab 1: your first post-quantum message](#lab-1-your-first-post-quantum-message)
- [Lab 2: the same message never looks the same twice](#lab-2-the-same-message-never-looks-the-same-twice)
- [Lab 3: tampering is detected](#lab-3-tampering-is-detected)
- [Lab 4: signatures](#lab-4-signatures)
- [Lab 5: what a KEM really does](#lab-5-what-a-kem-really-does)
- [Lab 6: the price is size](#lab-6-the-price-is-size)
- [Lab 7: two languages, one format](#lab-7-two-languages-one-format)
- [How the pieces fit together](#how-the-pieces-fit-together)
- [A learning path](#a-learning-path)
- [Project ideas](#project-ideas)
- [Questions to test yourself](#questions-to-test-yourself)
- [Contribute](#contribute)

## The problem in five minutes

Almost every secure connection today starts with public-key cryptography: RSA, Diffie-Hellman, or elliptic curves. Their security rests on two math problems that normal computers cannot solve in any reasonable time: factoring very large numbers, and computing discrete logarithms.

In 1994, the mathematician Peter Shor published an algorithm that solves both problems efficiently on a quantum computer. A quantum computer large and reliable enough to run it against real keys does not exist yet. Nobody knows exactly when one will.

That uncertainty is not a reason to wait, for two reasons:

1. **Harvest now, decrypt later.** An attacker can record encrypted traffic or steal encrypted files today and keep them. The day a capable quantum computer exists, everything protected only by RSA or elliptic curves becomes readable. Data that must stay secret for ten years is already at risk.
2. **Migrations are slow.** Replacing the cryptography inside every app, device, and protocol takes many years.

Not everything breaks. A second quantum algorithm, Grover's (1996), speeds up brute-force search, but only enough to halve the effective key length of symmetric ciphers. AES-256 and SHA-256 stay safe.

| Kind | Examples | Against a quantum computer |
| --- | --- | --- |
| Public-key encryption and key exchange | RSA, Diffie-Hellman, ECDH, X25519 | Broken by Shor's algorithm |
| Digital signatures | RSA, ECDSA, Ed25519 | Broken by Shor's algorithm |
| Symmetric encryption | AES-256 | Safe |
| Hashing | SHA-256, SHA-3 | Safe |

**Post-quantum cryptography** is the replacement for the first two rows: public-key algorithms that run on normal computers but rest on math problems that neither normal nor quantum computers are known to solve.

In August 2024, after an eight-year public competition, the US standards body NIST published the first three standards:

| Standard | Name | What it does | Built on |
| --- | --- | --- | --- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM (was CRYSTALS-Kyber) | Lets two sides agree on a secret key | Lattices |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA (was CRYSTALS-Dilithium) | Digital signatures | Lattices |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA (was SPHINCS+) | Digital signatures | Hash functions only |

pqckit puts these three behind one small API so you can use them, and experiment with them, without first implementing them.

## The words you will meet

| Word | Plain meaning |
| --- | --- |
| Public key | The half of a key pair you can give to anyone. It encrypts, or checks signatures. |
| Private key | The half you keep secret. It decrypts, or creates signatures. |
| KEM | Key Encapsulation Mechanism. A way to send someone a fresh random secret that only they can unwrap. ML-KEM is one. |
| Shared secret | The 32 random bytes both sides hold after a KEM. It becomes the key for fast symmetric encryption. |
| Symmetric encryption | Encryption where the same key locks and unlocks, such as AES-256-GCM. Fast, and quantum-safe. |
| Signature | Proof that a message came from the holder of a private key and was not changed. |
| Lattice | A regular grid of points in hundreds of dimensions. Finding the grid point closest to a slightly "noisy" point is believed to be hard, even for quantum computers. ML-KEM and ML-DSA rely on a version of this problem called Module Learning With Errors. |
| Hybrid | Using a classical algorithm and a post-quantum one together, so you stay safe if either holds. X-Wing is a hybrid KEM. |
| Security category | NIST's strength scale from 1 to 5. Category 3, the pqckit default, is roughly as hard to break as AES-192. |

## Set up

```sh
pip install pqckit              # Python 3.9+
npm install @pqckit/core        # JavaScript, Node.js 18+
```

The labs are in Python because it reads easily. Every call has the same name in JavaScript in camelCase (`generate_key_pair` is `generateKeyPair`), and JavaScript calls need `await`. Save each lab as a file and run it, or paste it into a Python prompt.

## Lab 1: your first post-quantum message

Make a key pair, lock a message with the public key, and open it with the private key.

```python
from pqckit import PQC

public_key, private_key = PQC.generate_key_pair()

encrypted = PQC.encrypt("Hello, future!", public_key)
decrypted = PQC.decrypt(encrypted, private_key)

print("public key starts with: ", public_key[:16], "... length", len(public_key))
print("private key length:     ", len(private_key))
print("ciphertext starts with: ", encrypted[:16], "... length", len(encrypted))
print("decrypted:              ", decrypted)
print(PQC.inspect_key(public_key))
```

**Notice:** the public key is long (1,592 characters) and the private key is short (99). The private key is stored as a small random seed; the full key is rebuilt from it when needed. `inspect_key` tells you the algorithm is ML-KEM-768.

**Try:** `PQC.generate_key_pair("ML-KEM-1024")` and `PQC.generate_key_pair("X-Wing")`. How do the lengths change?

## Lab 2: the same message never looks the same twice

```python
from pqckit import PQC

public_key, private_key = PQC.generate_key_pair()

first = PQC.encrypt("attack at dawn", public_key)
second = PQC.encrypt("attack at dawn", public_key)

print("same ciphertext?", first == second)
print("both decrypt?   ", PQC.decrypt(first, private_key) == PQC.decrypt(second, private_key))
```

**Notice:** the two ciphertexts differ, yet both decrypt to the same text. Every encryption uses fresh randomness.

**Why it matters:** if equal messages produced equal ciphertexts, an attacker watching the network could tell when you send the same thing twice, and could test guesses by encrypting them with your public key and comparing. Good encryption hides even that.

## Lab 3: tampering is detected

Flip part of a ciphertext, use the wrong key, and see what happens.

```python
from pqckit import PQC, PQCError

public_key, private_key = PQC.generate_key_pair()
_, wrong_private_key = PQC.generate_key_pair()
encrypted = PQC.encrypt("transfer 10 coins to Bob", public_key)

middle = len(encrypted) // 2
swapped = "A" if encrypted[middle] != "A" else "B"
modified = encrypted[:middle] + swapped + encrypted[middle + 1:]

for label, ciphertext, key in (("modified ciphertext", modified, private_key), ("wrong key", encrypted, wrong_private_key)):
    try:
        PQC.decrypt(ciphertext, key)
        print(label, "-> decrypted (this should never print)")
    except PQCError as error:
        print(label, "->", error.code)
```

**Notice:** both attempts fail with `DECRYPTION_FAILED`, and the error is identical for both causes on purpose. You never get back a slightly wrong message.

**Why it matters:** this is *authenticated* encryption. Without it, an attacker who cannot read a message could still change it, for example turning "10 coins" into "90 coins".

## Lab 4: signatures

Encryption keeps secrets. Signatures prove who wrote something. They use a different kind of key pair.

```python
from pqckit import PQC

public_key, private_key = PQC.generate_signing_key_pair()

message = "I, Alice, owe Bob 5 coins."
signature = PQC.sign(message, private_key)

print("algorithm:        ", PQC.inspect_key(public_key)["algorithm"])
print("signature length: ", len(signature))
print("genuine:          ", PQC.verify(message, signature, public_key))
print("changed message:  ", PQC.verify("I, Alice, owe Bob 500 coins.", signature, public_key))
print("signed twice, same signature?", PQC.sign(message, private_key) == signature)
```

**Notice:** changing one character makes verification return `False`. Signing the same message twice gives two different signatures, and both are valid, because signing mixes in fresh randomness.

**Try:** the hash-based standard, with `PQC.generate_signing_key_pair("SLH-DSA-SHA2-128s")`. The public key becomes tiny and the signature becomes much larger and slower to make. That is the trade: SLH-DSA depends only on hash functions, the most cautious assumption there is.

## Lab 5: what a KEM really does

`encrypt` in Lab 1 is not one algorithm. ML-KEM cannot encrypt your message directly. It can only do one thing: deliver a fresh random secret to the owner of a public key. Here is that step on its own.

```python
from pqckit import PQC

bob_public_key, bob_private_key = PQC.generate_key_pair()

# Alice: wrap a new random secret for Bob.
alice_secret, wrapped = PQC.encapsulate(bob_public_key)

# Bob: unwrap it.
bob_secret = PQC.decapsulate(wrapped, bob_private_key)

print("secret length:", len(alice_secret), "bytes")
print("same secret?  ", alice_secret == bob_secret)

# Now both hold the same key and can use fast symmetric encryption.
key = PQC.derive_key(alice_secret, info="lab5/chat")
locked = PQC.symmetric_encrypt("see you at noon", key)
print(PQC.symmetric_decrypt(locked, PQC.derive_key(bob_secret, info="lab5/chat")).decode())

# What if the wrapped secret is changed on the way?
damaged = bytes([wrapped[0] ^ 1]) + wrapped[1:]
print("damaged gives same secret?", PQC.decapsulate(damaged, bob_private_key) == alice_secret)
```

**Notice:** Alice and Bob end with the same 32 bytes without ever sending them. The damaged ciphertext does not raise an error. It quietly returns a different, useless secret.

**Why it matters:** that quiet behavior is called *implicit rejection* and FIPS 203 requires it. An error would tell an attacker something about the private key each time they tried a modified ciphertext. A random-looking answer tells them nothing.

## Lab 6: the price is size

Post-quantum algorithms are fast. What you pay is bytes. Print the real numbers:

```python
from pqckit import PQC

print(f"{'algorithm':22} {'standard':10} {'cat':>3} {'public key':>10} {'ct or sig':>10}")
for a in PQC.algorithms():
    size = a.get("ciphertext_bytes") or a.get("signature_bytes")
    print(f"{a['name']:22} {a['standard'][:10]:10} {a['security_category']:>3} {a['public_key_bytes']:>10} {size:>10}")
```

Compare with what the world uses today:

| | Classical | Post-quantum (pqckit default) |
| --- | --- | --- |
| Key exchange public key | X25519: 32 bytes | ML-KEM-768: 1,184 bytes |
| Signature | Ed25519: 64 bytes | ML-DSA-65: 3,309 bytes |

**Think about:** where does a 3,309-byte signature cause trouble? Consider a 4 KB cookie, a QR code, a single network packet of about 1,500 bytes, or a blockchain that stores every signature forever.

## Lab 7: two languages, one format

Keys and ciphertexts are plain strings with the same format in every language. Encrypt in Python, decrypt in JavaScript.

Run this Python script. It writes a private key and a ciphertext to `lab7.json`:

```python
import json
from pqckit import PQC

public_key, private_key = PQC.generate_key_pair()
with open("lab7.json", "w") as f:
    json.dump({"privateKey": private_key, "ciphertext": PQC.encrypt("Hello from Python", public_key)}, f)
print("wrote lab7.json")
```

Then run this with Node.js in the same folder (save it as `lab7.mjs`):

```js
import { readFileSync } from "node:fs";
import { PQC } from "@pqckit/core";

const { privateKey, ciphertext } = JSON.parse(readFileSync("lab7.json", "utf8"));
console.log(await PQC.decrypt(ciphertext, privateKey));   // Hello from Python
```

**Why it works:** every binding calls the same Rust core. The byte layout is documented in [formats.md](formats.md); reading it and decoding a ciphertext header by hand is a good exercise. Delete `lab7.json` afterwards: it holds a private key.

## How the pieces fit together

When you call `encrypt`, four things happen:

```text
            recipient's public key
                     │
                     ▼
   ┌─────────────────────────────────┐
1. │ ML-KEM: make a fresh shared      │──► KEM ciphertext (1,088 bytes)
   │ secret and wrap it               │
   └────────────────┬────────────────┘
                    ▼ shared secret (32 bytes)
   ┌─────────────────────────────────┐
2. │ HKDF-SHA256: turn the secret     │
   │ into an encryption key           │
   └────────────────┬────────────────┘
                    ▼ AES key
   ┌─────────────────────────────────┐
3. │ AES-256-GCM: encrypt the message │──► encrypted message + 16-byte tag
   │ in 64 KiB chunks                 │
   └─────────────────────────────────┘

4. Output = header + KEM ciphertext + encrypted chunks, written as text starting with "pqct_"
```

This combination of a KEM, a key derivation function, and a symmetric cipher is a standard called HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)). The slow, clever post-quantum math is used once, on 32 bytes. The message itself is protected by AES, which is fast and already quantum-safe.

pqckit does not implement these algorithms itself. It combines reviewed open-source implementations from the RustCrypto project; see [Under the hood](../README.md#under-the-hood).

## A learning path

1. **Use it.** Do the seven labs above. About an hour.
2. **Build something small.** Pick one of the [project ideas](#project-ideas), or run a full example app from [`examples/`](../examples).
3. **Read how it is applied.** [Add post-quantum encryption to your project](guide.md), then [algorithms.md](algorithms.md) and [security.md](security.md). Pay attention to the limitations; knowing what a tool does not do is most of security engineering.
4. **Read the background.**
   - NIST's project page: [Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography).
   - The standards themselves: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). Start with the overview sections; the algorithms are written as pseudocode.
   - [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) for HPKE.
   - Shor's original paper: [Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer](https://arxiv.org/abs/quant-ph/9508027).
5. **Read the code.** Start at [`core/src/bindings.rs`](../core/src/bindings.rs), the API every language wraps, and follow one `encrypt` call down. Then look at how the tests in [`core/tests/`](../core/tests) check the algorithms against NIST's official test vectors.
6. **Go deeper.** Implement a toy version of Learning With Errors with small numbers on paper or in a notebook to see why noise makes the problem hard. Keep toy code out of real projects.

## Project ideas

Small enough for a weekend, real enough for a portfolio or a class assignment.

| Project | You will learn |
| --- | --- |
| A command-line secret vault that stores encrypted notes in a JSON file | Key storage, `context`, error handling |
| An end-to-end encrypted chat between two terminals | KEM, key derivation, symmetric encryption, why authentication matters |
| A file-signing tool that verifies downloads | Signatures, public key distribution, fingerprints |
| A web form whose contents only the server can read ([Next.js example](../examples/nextjs)) | Browser and server roles, key pinning |
| A size and speed report for every algorithm, with charts | Benchmarking, the trade-offs between parameter sets |
| Take an open-source app that uses RSA and migrate it ([migration guides](migration/README.md)) | Real-world migration, running old and new side by side |
| Encrypt in one language and decrypt in another | Wire formats, interoperability |

## Questions to test yourself

1. Why is data encrypted with RSA today at risk, even though no quantum computer can break it today?
2. Why does AES-256 not need to be replaced?
3. `encrypt` works with only a public key. What can the receiver therefore *not* know about a message?
4. In Lab 5, why is returning a wrong secret safer than raising an error?
5. Why does pqckit use ML-KEM on 32 bytes and AES on the message, instead of ML-KEM on the whole message?
6. What does a `context` string protect against?
7. When would you choose SLH-DSA over ML-DSA, and what do you give up?
8. What is the argument for a hybrid such as X-Wing?

The answers are in the labs above, [algorithms.md](algorithms.md), and [security.md](security.md).

## Contribute

Reading, testing, and questioning a cryptography library is one of the best ways to learn, and it helps everyone who uses it.

- Found something unclear in this page? Open an issue or a pull request.
- Want a first contribution? Translate a lab to another language binding, add an example app, or improve an error message. See [CONTRIBUTING.md](../CONTRIBUTING.md).
- Think you found a security problem? Do not open a public issue. Follow [SECURITY.md](../SECURITY.md).

Teachers: you are welcome to use these labs in a course. The project is Apache 2.0 licensed.
