import { serverKeys } from "@/lib/keys";

export const runtime = "nodejs";

export async function GET() {
  const { encryption, signing } = await serverKeys();
  return Response.json({ encryptionKey: encryption.publicKey, signingKey: signing.publicKey });
}
