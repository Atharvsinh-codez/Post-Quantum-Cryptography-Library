import { useEffect, useState } from "react";
import { PQC, type KeyPair } from "@pqckit/core";

/**
 * Creates an encryption key pair once and keeps it in memory. Real apps usually load the
 * recipient's public key from a server and never hold the private key in the browser.
 */
export function useKeyPair(kind: "encryption" | "signing") {
  const [keys, setKeys] = useState<KeyPair | null>(null);
  useEffect(() => {
    let active = true;
    (kind === "encryption" ? PQC.generateKeyPair() : PQC.generateSigningKeyPair()).then((pair) => {
      if (active) setKeys(pair);
    });
    return () => {
      active = false;
    };
  }, [kind]);
  return keys;
}
