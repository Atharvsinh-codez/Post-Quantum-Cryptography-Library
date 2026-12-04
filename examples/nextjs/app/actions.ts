"use server";

import { PQC } from "@pqckit/core";
import { serverKeys } from "@/lib/keys";

/** Server Action: signs a document on the server with the server's ML-DSA key. */
export async function signDocument(text: string) {
  const { signing } = await serverKeys();
  return { signature: await PQC.sign(text, signing.privateKey), publicKey: signing.publicKey };
}
