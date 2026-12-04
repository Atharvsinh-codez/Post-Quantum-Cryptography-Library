import "server-only";
import { PQC } from "@pqckit/core";

// Set PQC_ENCRYPTION_KEY and PQC_SIGNING_KEY (pqsk_...) in your environment for real deployments.
// Without them a temporary key pair is generated per server process.
async function load(variable: string, generate: () => Promise<{ privateKey: string }>) {
  const fromEnv = process.env[variable];
  if (!fromEnv) console.warn(`${variable} is not set; using a temporary key.`);
  const privateKey = fromEnv ?? (await generate()).privateKey;
  return { privateKey, publicKey: await PQC.getPublicKey(privateKey) };
}

let keys: Promise<{
  encryption: { privateKey: string; publicKey: string };
  signing: { privateKey: string; publicKey: string };
}> | undefined;

export function serverKeys() {
  keys ??= (async () => ({
    encryption: await load("PQC_ENCRYPTION_KEY", () => PQC.generateKeyPair()),
    signing: await load("PQC_SIGNING_KEY", () => PQC.generateSigningKeyPair()),
  }))();
  return keys;
}

export const MESSAGE_CONTEXT = "example/nextjs/messages";
