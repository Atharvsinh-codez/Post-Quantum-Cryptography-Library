import { SecureForm } from "./secure-form";

export default function Page() {
  return (
    <main style={{ maxWidth: 640, margin: "3rem auto", fontFamily: "system-ui, sans-serif" }}>
      <h1>pqckit with Next.js</h1>
      <p>
        The browser encrypts the message with the server&apos;s ML-KEM-768 public key. Only the route
        handler can decrypt it. The server answers with a receipt signed with ML-DSA-65, which the
        browser verifies.
      </p>
      <SecureForm />
    </main>
  );
}
