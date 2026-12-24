# Native SDK development packages

Connect development builds can be bundled into a versioned ZIP for redistribution
to authorized consumers. This does not promote a build to Gold or change any
consumer's current SDK pin. Public release licensing and acceptance remain
separate decisions.

## Build and package

On a clean native Windows, Linux or macOS checkout, with Rust and Python 3.11+:

```sh
cargo test --workspace --locked
cargo build --workspace --release --locked
python scripts/package_sdk.py build
```

Run the platform's existing integration checks before publishing. The Rust
validation workflow additionally runs the packaging helper tests and retains
packages as CI artifacts. Existing Windows SDK artifacts are unchanged.

The archive is placed under `target/sdk-packages/`. Version format is
`<crate-version>-dev.<full-git-commit>`; the filename adds platform and native
architecture. It contains the dynamic library, Windows import library where
applicable, public headers, the function schema
(`schema/function-schema.json`), account/relay ABI docs, README and a manifest
with source commit and per-file SHA-256.

For developers who should read before they build, `python scripts/package_sdk.py docs`
writes `toastram-connect-docs-<version>.zip` next to it: the README, the account, relay and
operations guides, the headers and the function schema, with a manifest of SHA-256s, and
no library. It is the same on every platform.

The function schema lists every exported C function and constant, each with the
SDK version that introduced it, and the `schemaId` that `toastVersion()` returns.
It is generated from the public headers with
`python scripts/function_schema.py generate`; CI runs `check --library` after
every release build and fails if the schema is stale or the library's exports
differ from it. The tool prints the archive SHA-256. Build
on the intended native host; this path does not package cross-compiled targets.
Use a fresh release build for the exact clean checkout, not a stale target
directory. The script checks input files, not the provenance of an already
compiled binary.

## Explicit publication

Gitea's Generic Package Registry accepts an arbitrary archive. This release path
has no automatic publication on a branch push, no deletion/overwrite and no
consumer updates. A package belongs to an owner rather than a repository;
confirm owner-level package visibility is appropriate for SDK binaries before
publishing. The package registry's access policy can differ from the source
repository's. License selection is still pending.

On a trusted build host, provide an owner-authorized package read/write token
as the environment variable `TOASTRAM_PACKAGE_TOKEN` (local secret storage or
CI secret binding; never commit, print or paste it into shared logs).
The current publisher is intentionally fixed to the first-party HTTPS endpoint
`git.raznet.online` and package owner `razor5070`.

```sh
python scripts/package_sdk.py publish target/sdk-packages/<archive-name>.zip
```

The publisher validates the archive, uploads it to the generic package
`toastram-connect`, then downloads it and verifies SHA-256. Existing filenames
are not overwritten; a conflict or uncertain transfer must be inspected before
retry. Multiple native platforms can publish their distinct filenames to the
same source-commit version.

After the first successful upload, use the package settings in Gitea to link
`toastram-connect` to `razor5070/Toastram-Connect`. This displays the owner-level
package on the SDK repository's Packages tab. Do not use the package to update
consumer pins until that exact build has passed the applicable integration
gates and the owner authorizes adoption.

The packaging helper does not select a final license, configure registry
permissions, or qualify additional target architectures.
