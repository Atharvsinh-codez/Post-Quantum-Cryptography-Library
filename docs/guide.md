# Add post-quantum encryption to your project

This guide takes an existing app and makes its sensitive data safe against a future quantum computer. It takes about ten minutes for a first working version.

You do not need to know any cryptography to follow it. If you want to understand what is happening underneath, read [Learn post-quantum cryptography](learn.md) afterwards.

> pqckit is version 0.1.0 and has not had an independent security audit. Read [security.md](security.md) before you rely on it for production data.

## Contents

- [The short version](#the-short-version)
- [What to protect first](#what-to-protect-first)
- [Way 1: let your coding agent do it](#way-1-let-your-coding-agent-do-it)
- [Way 2: do it by hand](#way-2-do-it-by-hand)
- [Recipes](#recipes)
- [Moving existing data](#moving-existing-data)
- [Check your sizes](#check-your-sizes)
- [Test it](#test-it)
- [Checklist before production](#checklist-before-production)
- [What this does not do](#what-this-does-not-do)

## The short version

```sh
npm install @pqckit/core     # or: pip install pqckit
```

```js
import { PQC } from "@pqckit/core";

const keys = await PQC.generateKeyPair();                           // once; store the private key as a secret
const encrypted = await PQC.encrypt("secret", keys.publicKey);      // anywhere, with the public key
const decrypted = await PQC.decrypt(encrypted, keys.privateKey);    // only where the private key lives
console.log(decrypted);                                             // "secret"
```

That is the whole idea. The rest of this guide is about where the keys live and which data to protect.

## What to protect first

A quantum computer breaks RSA, ECDH, ECDSA, and EdDSA. It does not break AES-256, SHA-256, HMAC, or password hashing. So you only need to change the places where your app uses public-key cryptography, or where it should but stores plain text today.

| Your app has | Risk | Do this |
| --- | --- | --- |
| Sensitive fields in a database (tokens, health data, messages, documents) | Stolen today, decrypted later | [Encrypt a field before you save it](#encrypt-a-field-before-you-save-it) |
| Data sent from the browser or a mobile app that the server must keep private for years | Recorded in transit today, decrypted later | [Encrypt in the browser, decrypt on the server](#encrypt-in-the-browser-decrypt-on-the-server) |
| RSA or ECDH in your own code | Broken by a quantum computer | [Migration guides](migration/README.md) |
| Webhooks, API responses, releases, or tokens signed with RSA, ECDSA, or Ed25519 | Forged once a quantum computer exists | [Sign and verify](#sign-and-verify) |
| Uploaded files and backups | Stolen today, decrypted later | [Encrypt files](#encrypt-files) |
| HTTPS | Handled by your TLS stack, not by pqckit | [TLS vs. application-layer encryption](migration/tls.md) |

Start with the data that must stay secret the longest.

## Way 1: let your coding agent do it

pqckit ships an agent skill called **Add-Post-Quantum-Cryptography**. It teaches a coding agent to find the right places in your project, add pqckit with real library calls, keep private keys on the server, and tell you honestly what is and is not protected.

1. Copy the skill into your project (this example is for Claude Code; the paths for Codex, Cursor, GitHub Copilot, Factory Droid, and others are in the [skill README](../skills/add-post-quantum-cryptography/README.md)):

   ```sh
   git clone --depth 1 https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit /tmp/pqckit
   mkdir -p .claude/skills && cp -R /tmp/pqckit/skills/add-post-quantum-cryptography .claude/skills/
   ```

2. Start a new session and ask in plain words:

   - "Add post-quantum encryption to the messages in this app."
   - "Replace our RSA field encryption with post-quantum encryption and migrate existing rows."
   - "Sign our webhooks with ML-DSA and verify them in the receiver."

3. Read what the agent reports: what changed, where the keys live, and what you must set in production.

If your tool has no skill support, point the agent at [`context.txt`](../context.txt) or [`llms.txt`](../llms.txt) instead.

## Way 2: do it by hand

### Step 1: install

```sh
npm install @pqckit/core     # JavaScript and TypeScript: Node.js 18+, browsers, Next.js, Electron, Tauri
pip install pqckit           # Python 3.9+
```

Rust, Swift, Kotlin, and C are built from source for now. See [platforms.md](platforms.md).

### Step 2: create your keys, once

An encryption key pair has two halves. The public key (`pqpk_...`) encrypts and can be shared with anyone. The private key (`pqsk_...`) decrypts and is a secret.

Run one of these in your project folder. Each prints two lines you can put in your `.env` file or your secret manager:

```sh
node --input-type=module -e 'import { PQC } from "@pqckit/core"; const k = await PQC.generateKeyPair(); console.log("PQC_PUBLIC_KEY=" + k.publicKey + "\nPQC_PRIVATE_KEY=" + k.privateKey);'
```

```sh
python -c 'from pqckit import PQC; pk, sk = PQC.generate_key_pair(); print(f"PQC_PUBLIC_KEY={pk}\nPQC_PRIVATE_KEY={sk}")'
```

### Step 3: store the private key like a password

- Put it in a server-side environment variable or a secret manager.
- Never commit it, never log it, never send it to the browser. In Next.js, never use a `NEXT_PUBLIC_` name for it.
- Back it up. If you lose an encryption private key, the data encrypted to it is gone.

Where to keep keys on servers, desktops, iOS, and Android: [key-management.md](key-management.md).

### Step 4: encrypt and decrypt

Pick the recipe below that matches your app.

## Recipes

Every recipe uses real library calls. The JavaScript and Python blocks run as written.

### Encrypt a field before you save it

Encrypt on the way into the database, decrypt on the way out. The `context` ties the ciphertext to its purpose, so a value copied into another column or another user's row will not decrypt.

```js
import { PQC } from "@pqckit/core";

// In your app these come from process.env.PQC_PUBLIC_KEY and process.env.PQC_PRIVATE_KEY.
const { publicKey, privateKey } = await PQC.generateKeyPair();

const userId = "user_42";
const context = `users/${userId}/notes/v1`;

const stored = await PQC.encrypt("My private note", publicKey, { context });   // save this string
const note = await PQC.decrypt(stored, privateKey, { context });               // read it back

console.log(stored.slice(0, 5), note);   // pqct_ My private note
```

```python
from pqckit import PQC

# In your app these come from os.environ["PQC_PUBLIC_KEY"] and os.environ["PQC_PRIVATE_KEY"].
public_key, private_key = PQC.generate_key_pair()

user_id = "user_42"
context = f"users/{user_id}/notes/v1"

stored = PQC.encrypt("My private note", public_key, context=context)   # save this string
note = PQC.decrypt(stored, private_key, context=context)               # read it back

print(stored[:5], note)   # pqct_ My private note
```

For objects, use `encryptJSON` and `decryptJSON` (`encrypt_json` and `decrypt_json` in Python). The ciphertext is text, so it fits a `TEXT` column; see [Check your sizes](#check-your-sizes).

### Encrypt in the browser, decrypt on the server

The browser only ever has the public key. The data is encrypted before it leaves the page, and only your server can read it.

```ts
// Client component (browser). The public key is safe to ship in your bundle.
import { PQC } from "@pqckit/core";

const SERVER_PUBLIC_KEY = "pqpk_...";   // the value of PQC_PUBLIC_KEY

export async function sendMessage(text: string) {
  const body = await PQC.encrypt(text, SERVER_PUBLIC_KEY, { context: "messages/v1" });
  await fetch("/api/messages", { method: "POST", body });
}
```

```ts
// Route handler (server). Only this side has the private key.
import { PQC } from "@pqckit/core";

export async function POST(request: Request) {
  const text = await PQC.decrypt(await request.text(), process.env.PQC_PRIVATE_KEY!, { context: "messages/v1" });
  // save or process `text`
  return Response.json({ ok: true });
}
```

Put the public key inside the client, as above, instead of fetching it at runtime. If you must fetch it, compare its fingerprint with a known value first (`PQC.inspectKey(key)`), or an attacker who can change it in transit can read everything.

Keep HTTPS on. pqckit protects the message; TLS protects the connection, the cookies, and the headers.

Full working apps: [Next.js](../examples/nextjs), [React](../examples/react), [Express](../examples/express), [FastAPI](../examples/fastapi), [Flask](../examples/flask), [Django](../examples/django), [Tauri](../examples/tauri).

### Sign and verify

Signing proves who made something and that it was not changed. It uses a separate key pair: the private key signs, the public key verifies.

```js
import { PQC } from "@pqckit/core";

const signer = await PQC.generateSigningKeyPair();   // once; keep signer.privateKey secret

const payload = JSON.stringify({ event: "invoice.paid", id: 1042 });
const signature = await PQC.sign(payload, signer.privateKey, { context: "webhooks/v1" });

// The receiver has only the public key.
const ok = await PQC.verify(payload, signature, signer.publicKey, { context: "webhooks/v1" });
const tampered = await PQC.verify(payload + " ", signature, signer.publicKey, { context: "webhooks/v1" });

console.log(ok, tampered);   // true false
```

```python
from pqckit import PQC

public_key, private_key = PQC.generate_signing_key_pair()   # once; keep private_key secret

payload = '{"event": "invoice.paid", "id": 1042}'
signature = PQC.sign(payload, private_key, context="webhooks/v1")

ok = PQC.verify(payload, signature, public_key, context="webhooks/v1")
tampered = PQC.verify(payload + " ", signature, public_key, context="webhooks/v1")

print(ok, tampered)   # True False
```

A default signature is about 4,400 characters of text. That is too big for a cookie and close to the header limit of many servers, so send signatures in the body.

### Encrypt files

Files are streamed in 64 KiB chunks, so a large file does not need to fit in memory. A decrypted file is only written if every chunk is authentic.

```python
import os, tempfile
from pqckit import PQC

public_key, private_key = PQC.generate_key_pair()
folder = tempfile.mkdtemp()
plain, locked, opened = (os.path.join(folder, name) for name in ("report.txt", "report.txt.pqc", "report.out.txt"))

with open(plain, "w") as f:
    f.write("quarterly numbers")

PQC.encrypt_file(plain, locked, public_key)
PQC.decrypt_file(locked, opened, private_key)

print(open(opened).read())   # quarterly numbers
```

In Node.js the same calls are `PQC.encryptFile` and `PQC.decryptFile`. In the browser, use `PQC.encryptStream` with a `File` or `Blob`; see [api.md](api.md#encryptstream--decryptstream-javascript).

### Agree on a shared secret (replaces ECDH)

Use this when two sides need a session key, for example for a chat or a custom protocol. One side wraps a fresh secret for the other side's public key; both end up with the same 32 bytes.

```js
import { PQC } from "@pqckit/core";

const bob = await PQC.generateKeyPair();

// Alice
const { sharedSecret, ciphertext } = await PQC.encapsulate(bob.publicKey);   // send `ciphertext` to Bob
const aliceKey = await PQC.deriveKey(sharedSecret, { info: "chat/v1" });
const message = await PQC.symmetricEncrypt("hello Bob", aliceKey);

// Bob
const bobKey = await PQC.deriveKey(await PQC.decapsulate(ciphertext, bob.privateKey), { info: "chat/v1" });
const text = new TextDecoder().decode(await PQC.symmetricDecrypt(message, bobKey));

console.log(text);   // hello Bob
```

More detail, including authentication: [migration/ecdh.md](migration/ecdh.md).

## Moving existing data

If you already have RSA-encrypted or plain values in your database, you do not need a big-bang migration. pqckit ciphertexts start with `pqct_`, so old and new values can share a column.

1. **Write new, read both.** Encrypt everything new with pqckit. When reading, check the prefix:

   ```python
   from pqckit import PQC

   public_key, private_key = PQC.generate_key_pair()

   def decrypt_legacy(value):
       return value   # your existing RSA or plain-text path goes here

   def read_field(value):
       if value.startswith("pqct_"):
           return PQC.decrypt(value, private_key)
       return decrypt_legacy(value)

   print(read_field(PQC.encrypt("new row", public_key)), "|", read_field("old row"))   # new row | old row
   ```

2. **Re-encrypt in the background.** Walk the old rows, decrypt with the old path, encrypt with pqckit, save.
3. **Remove the old path** when no old rows are left.

Step-by-step guides: [from RSA](migration/rsa.md), [from ECDH or X25519](migration/ecdh.md), [from ECDSA or EdDSA](migration/ecdsa-eddsa.md).

## Check your sizes

Post-quantum keys, ciphertexts, and signatures are larger than the classical ones. This is the most common surprise.

| Thing | Size with the defaults |
| --- | --- |
| Public key (text) | 1,592 characters |
| Private key (text) | 99 characters |
| Encrypted short message (text) | about 1,500 characters, plus 4/3 of the message length |
| Signature (text) | about 4,400 characters |

So: use `TEXT` columns instead of `VARCHAR(255)`, keep ciphertexts and signatures out of cookies (4 KB limit) and URLs, and send them in the request body instead of a header (many servers limit headers to about 8 KB).

Exact numbers for every algorithm: [algorithms.md](algorithms.md).

## Test it

Add one round-trip test and one failure test. A wrong key, a wrong context, or a changed ciphertext must fail, and it fails with a `PQCError` whose `code` is `DECRYPTION_FAILED`.

```python
from pqckit import PQC, PQCError

public_key, private_key = PQC.generate_key_pair()
_, other_private_key = PQC.generate_key_pair()

encrypted = PQC.encrypt("secret", public_key, context="test/v1")
assert PQC.decrypt(encrypted, private_key, context="test/v1") == "secret"

for key, context in ((other_private_key, "test/v1"), (private_key, "other/v1")):
    try:
        PQC.decrypt(encrypted, key, context=context)
        raise AssertionError("decryption should have failed")
    except PQCError as error:
        assert error.code == "DECRYPTION_FAILED"

print("ok")
```

Do not replace pqckit with a mock in tests. It is fast enough to call for real, and a mock would hide the size and error behavior you need to see.

## Checklist before production

- [ ] The private key is in a secret manager or a server-side environment variable, and it is backed up.
- [ ] The private key is not in the repository, the logs, the browser bundle, or any error report.
- [ ] Clients get the public key from their own bundle, or check its fingerprint.
- [ ] Every `encrypt` and `sign` call has a `context` that names its purpose.
- [ ] Database columns, headers, and cookies have room for the larger values.
- [ ] HTTPS is still on.
- [ ] You have a plan to rotate keys: [key-management.md](key-management.md).
- [ ] You have read [security.md](security.md) and accept that pqckit is pre-release and not audited.

## What this does not do

- **It does not replace HTTPS.** pqckit encrypts your data, not your connection. Turn on post-quantum key exchange in your TLS stack separately: [migration/tls.md](migration/tls.md).
- **`encrypt` does not prove who sent a message.** Anyone with the public key can encrypt. If the receiver needs to know the sender, sign the message too.
- **`encrypt` has no forward secrecy.** Someone who later steals the private key can read old ciphertexts. Use `encapsulate` with fresh keys per session if you need that.
- **It does not protect a compromised server.** If an attacker can read your private key, they can read your data.

Next: [API reference](api.md), [algorithms](algorithms.md), [security model](security.md), or [learn how it works](learn.md).
