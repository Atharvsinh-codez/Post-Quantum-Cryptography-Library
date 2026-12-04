import { defineConfig } from "tsup";

const shared = {
  format: ["esm", "cjs"] as const,
  target: "es2020",
  dts: true,
  sourcemap: false,
  splitting: false,
  treeshake: true,
  outExtension: ({ format }: { format: string }) => ({ js: format === "cjs" ? ".cjs" : ".js" }),
};

export default defineConfig([
  { ...shared, entry: { node: "src/node.ts" }, platform: "node", clean: true },
  { ...shared, entry: { browser: "src/browser.ts" }, platform: "browser", format: ["esm"] },
]);
