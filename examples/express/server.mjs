// Express server that receives post-quantum encrypted messages and signs its responses.
//
//   PQC_ENCRYPTION_KEY=pqsk_...  private key for decryption (generated if unset)
//   PQC_SIGNING_KEY=pqsk_...     private key for signing (generated if unset)
import express from "express";
import { PQC, PQCError } from "@pqckit/core";

async function loadKey(variable, generate) {
  const privateKey = process.env[variable] ?? (await generate()).privateKey;
  if (!process.env[variable]) {
    console.warn(`${variable} is not set; using a temporary key that is lost on restart.`);
  }
  return { privateKey, publicKey: await PQC.getPublicKey(privateKey) };
}

const encryption = await loadKey("PQC_ENCRYPTION_KEY", () => PQC.generateKeyPair());
const signing = await loadKey("PQC_SIGNING_KEY", () => PQC.generateSigningKeyPair());

const app = express();
app.use(express.json({ limit: "1mb" }));

// Clients fetch these once and pin them (compare the fingerprint out of band).
app.get("/api/keys", async (_req, res) => {
  res.json({
    encryptionKey: encryption.publicKey,
    signingKey: signing.publicKey,
    fingerprint: (await PQC.inspectKey(encryption.publicKey)).fingerprint,
  });
});

// Receives { ciphertext: "pqct_..." } encrypted to the server's encryption key.
app.post("/api/messages", async (req, res, next) => {
  try {
    const message = await PQC.decryptJSON(req.body.ciphertext, encryption.privateKey, {
      context: "example/messages",
    });
    const receipt = JSON.stringify({ received: message, at: new Date().toISOString() });
    res.json({ receipt, signature: await PQC.sign(receipt, signing.privateKey) });
  } catch (error) {
    next(error);
  }
});

app.use((error, _req, res, _next) => {
  if (error instanceof PQCError) {
    // Do not echo details about why decryption failed back to the client.
    return res.status(400).json({ error: error.code });
  }
  console.error(error);
  res.status(500).json({ error: "INTERNAL_ERROR" });
});

const port = Number(process.env.PORT ?? 3000);
app.listen(port, () => console.log(`listening on http://localhost:${port}`));
