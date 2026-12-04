# TLS vs. application-layer encryption

## Short answer

- **To protect data in transit between a client and your server, use TLS with post-quantum key exchange.** It is usually a configuration change, and you should do it whether or not you use pqckit.
- **Use pqckit for what TLS cannot do:** data at rest, data that passes through intermediaries (CDNs, load balancers, queues, third-party services), end-to-end encryption between users, files, backups, signed documents and releases, and custom protocols.

## What TLS covers

TLS protects one connection, hop by hop. It ends at the first TLS terminator, which is often a CDN or load balancer, not your application. Once the data arrives it is plaintext in logs, databases, queues, and backups.

Since 2024 most browsers and major TLS stacks negotiate a hybrid post-quantum key exchange, **X25519MLKEM768**, when both sides support it. Recordings of those connections are protected against future quantum decryption. The certificates (signatures) are still classical; that is acceptable for now because forging a certificate requires a quantum computer at the time of the connection.

## Turning on post-quantum TLS

Support changes quickly; check your exact versions.

| Component | Status (verify for your version) |
| --- | --- |
| Chrome, Edge (131+), Firefox (132+), Safari (iOS 26 / macOS 26) | X25519MLKEM768 on by default |
| OpenSSL 3.5+ | ML-KEM and the X25519MLKEM768 group built in and in the default group list |
| BoringSSL, AWS-LC | Supported |
| Go 1.24+ `crypto/tls` | X25519MLKEM768 on by default |
| rustls 0.23 (aws-lc-rs provider) | Supported; on by default in recent releases |
| Java | Check the JDK release notes; ML-KEM (JEP 496) is available in JDK 24, TLS hybrid groups come later |
| CDNs and cloud load balancers | Cloudflare supports it for client and origin connections; check your provider's documentation for others |

### nginx (built with OpenSSL 3.5+)

```nginx
ssl_protocols TLSv1.3 TLSv1.2;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

### Caddy

Caddy uses Go's `crypto/tls`, so recent releases negotiate X25519MLKEM768 automatically.

### Node.js

Node.js uses its bundled OpenSSL. Releases built with OpenSSL 3.5 or later (for example Node.js 24 with OpenSSL 3.5.8) can negotiate X25519MLKEM768; check `process.versions.openssl`. To set groups explicitly:

```js
https.createServer({ key, cert, ecdhCurve: "X25519MLKEM768:X25519" }, app);
```

To check what a connection negotiated from Node.js:

```js
const socket = tls.connect({ host: "example.com", port: 443, servername: "example.com", ecdhCurve: "X25519MLKEM768:X25519" }, () => {
  console.log(socket.getEphemeralKeyInfo()); // { type: 'TLSGroup', name: 'X25519MLKEM768' }
  socket.end();
});
```

### Check a server

```sh
openssl s_client -connect example.com:443 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -i "group"
```

With OpenSSL 3.5+ this prints the negotiated group. Browser developer tools also show it (Chrome: Security panel, "Key exchange").

## When to add pqckit on top of TLS

| Situation | Why TLS is not enough | pqckit |
| --- | --- | --- |
| Sensitive fields stored in a database | TLS ends at the server | `encrypt` before storing, `decrypt` on use |
| Data passes a CDN, proxy, or message queue you do not trust with plaintext | TLS terminates at each hop | Encrypt to the final recipient's public key |
| End-to-end encrypted messaging or file sharing | The server must not read the content | Encrypt in the client to the recipient's key |
| Backups and exports | Long-lived data at rest | `encryptFile` |
| Webhooks, API responses, audit logs that must be verifiable later | TLS proves nothing after the connection closes | `sign` / `verify` |
| Software releases, firmware, configuration | Authenticity must survive distribution | `sign` with ML-DSA or SLH-DSA |
| Your TLS stack cannot do PQ key exchange yet (old clients, embedded devices) | Recorded traffic can be decrypted later | Encrypt payloads with pqckit inside the existing channel |

Keep TLS on in every case. pqckit adds protection; it does not replace transport security, server authentication, or certificate validation.
