import { invoke } from "@tauri-apps/api/core";
import { PQC } from "@pqckit/core";

const log = document.querySelector<HTMLPreElement>("#log")!;
const message = document.querySelector<HTMLTextAreaElement>("#message")!;
const context = "example/tauri/messages";

document.querySelector("#run")!.addEventListener("click", async () => {
  try {
    const [encryptionKey, signingKey] = await invoke<[string, string]>("public_keys");
    const ciphertext = await PQC.encrypt(message.value, encryptionKey, { context });
    const decrypted = await invoke<string>("decrypt_message", { ciphertext });
    const signature = await invoke<string>("sign_message", { message: decrypted });
    const valid = await PQC.verify(decrypted, signature, signingKey);
    log.textContent = `Rust decrypted: ${decrypted}\nRust signature verified in the webview: ${valid}`;
  } catch (error) {
    // Commands reject with the pqckit error code.
    log.textContent = `Error: ${error}`;
  }
});
