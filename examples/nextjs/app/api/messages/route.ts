import { PQC, PQCError } from "@pqckit/core";
import { MESSAGE_CONTEXT, serverKeys } from "@/lib/keys";

// pqckit runs WebAssembly compiled at startup, which the Edge runtime does not allow.
export const runtime = "nodejs";

export async function POST(request: Request) {
  const { encryption, signing } = await serverKeys();
  try {
    const { ciphertext } = (await request.json()) as { ciphertext: string };
    const message = await PQC.decryptJSON<{ text: string }>(ciphertext, encryption.privateKey, {
      context: MESSAGE_CONTEXT,
    });
    const receipt = JSON.stringify({ received: message.text, at: new Date().toISOString() });
    return Response.json({ receipt, signature: await PQC.sign(receipt, signing.privateKey) });
  } catch (error) {
    if (error instanceof PQCError) return Response.json({ error: error.code }, { status: 400 });
    throw error;
  }
}
