// Copies the repository license next to the package and checks that the build output exists.
import { copyFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
for (const file of ["dist/node.js", "dist/node.cjs", "dist/browser.js", "dist/node.d.ts"]) {
  if (!existsSync(join(root, file))) {
    throw new Error(`${file} is missing. Run "npm run build" before packing.`);
  }
}
copyFileSync(join(root, "..", "..", "LICENSE"), join(root, "LICENSE"));
