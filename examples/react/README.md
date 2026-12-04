# React (Vite) example

Encrypts, decrypts, signs, and verifies entirely in the browser with the WebAssembly build of pqckit.

```sh
npm install
npm run dev
```

`package.json` points at the local package; build it first with `npm run build` in `packages/javascript`. In your own app use `npm install @pqckit/core`.

Notes:

- No bundler configuration is needed. The WebAssembly module is embedded in the package, so Vite, webpack, Rollup, esbuild, Parcel, and Turbopack all work without plugins.
- The first call initializes the module (a few milliseconds). Call `await ready()` early if you want to do this up front.
- Keep private keys out of the browser when you can. A common pattern is: the server publishes its public key, the browser encrypts to it, and only the server decrypts. See `examples/nextjs`.
