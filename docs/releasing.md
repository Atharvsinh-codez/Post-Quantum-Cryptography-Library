# Releasing

Releases are published by [`.github/workflows/release.yml`](../.github/workflows/release.yml) when a tag `v*` is pushed. The workflow builds and tests the npm package, builds Python wheels (Linux x86_64/aarch64 glibc and musl, macOS x86_64/arm64, Windows x64; one `abi3` wheel per platform covers Python 3.9+) and an sdist, and publishes the Rust crates.

## One-time setup

### npm (`@pqckit/core`)

The package lives in the npm organization `pqckit` (npm refused the unscoped name `pqckit` as too similar to `pdfkit`). Create the free organization once (npmjs.com > Add Organization > Unlimited public packages) and make sure the publishing account is an owner or a member of a team with write access. Granular tokens must include the `@pqckit` scope or the organization.

npm trusted publishing (OIDC, no long-lived token) can only be configured on a package that already exists, so the first version needs a token:

1. Create an npm account with two-factor authentication.
2. Create a **granular access token** (npmjs.com > Access Tokens > Generate New Token > Granular): permission *Read and write*, packages *All packages* (the package does not exist yet), and *Bypass two-factor authentication* enabled so CI can publish. Use a short expiry.
3. Add it to GitHub: repository Settings > Secrets and variables > Actions > New repository secret, name `NPM_TOKEN`.
4. After the first release, open the package on npmjs.com > Settings > **Trusted Publisher** > GitHub Actions: organization/user `Atharvsinh-codez`, repository `post-quantum-cryptography-kit`, workflow `release.yml`, no environment. Under *Allowed actions*, allow `npm publish` (otherwise only staged publishing is allowed).
5. Delete the `NPM_TOKEN` secret and revoke the token. Optionally set the package to *Require two-factor authentication and disallow tokens*.

Alternatively, publish 0.1.0 by hand from a local build (`npm login`, then `npm run build && npm publish --access public` in `packages/javascript`) and start at step 4.

### PyPI (`pqckit`)

PyPI supports trusted publishing for projects that do not exist yet:

1. Create a PyPI account with two-factor authentication.
2. Go to <https://pypi.org/manage/account/publishing/> and add a **pending publisher** (GitHub): PyPI project name `pqckit`, owner `Atharvsinh-codez`, repository `post-quantum-cryptography-kit`, workflow `release.yml`, environment `pypi`.
3. In GitHub, create the environment: repository Settings > Environments > New environment, name `pypi`. Optionally add yourself as a required reviewer so each upload needs approval.

A pending publisher does not reserve the name; publish soon after creating it.

### crates.io (`pqckit-core`, `pqckit`)

1. Log in to <https://crates.io> with GitHub and verify your email.
2. Account Settings > API Tokens > New Token with the scopes `publish-new` and `publish-update` (restricted to `pqckit*` if you like).
3. Add it as the repository secret `CARGO_REGISTRY_TOKEN`.

## Each release

1. Update the version in `Cargo.toml` (`[workspace.package]`), `packages/javascript/package.json`, and `packages/python/pyproject.toml`, plus the `pqckit-core` dependency version in `Cargo.toml` if it is pinned.
2. Move the "Unreleased" notes in `CHANGELOG.md` under the new version.
3. Optional dry run: Actions > Release > Run workflow with *dry_run* checked. It builds everything without publishing. To release a single registry, run the workflow manually with *dry_run* unchecked and *target* set to `npm`, `pypi`, or `crates`.
4. Commit, then tag and push: `git tag v0.1.0 && git push origin v0.1.0`.
5. Check the published packages: `npm view @pqckit/core`, `pip install pqckit`, `cargo add pqckit` in a scratch project.
6. Update the README install section once the packages are live.

Swift and Kotlin are not on a registry yet. Publishing them later means attaching a prebuilt `PQCKitFFI.xcframework.zip` to a GitHub release and using a SwiftPM `binaryTarget`, and an Android AAR on Maven Central.
