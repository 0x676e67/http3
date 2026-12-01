# ng bindings

This workspace maintains the four Rust bindings used by the HTTP/3 interop
tests and benchmark. It builds ngtcp2 and nghttp3 from pinned Git submodules.
Interop tests and benchmarks select published crate versions independently
of this workspace.

## Releases

Update the bundled version in the corresponding sys crate's README whenever
its submodule commit changes. Release-plz uses packaged file changes to
identify commits for the release PR.

After the dependency update reaches `main`, the
[ng bindings workflow](../../.github/workflows/release-plz-ng.yml) opens a
release PR with the four crate versions and their internal requirements updated.
Merge that release PR to publish to crates.io.

Before the first publish, register a crates.io Trusted Publisher for each of
`nghttp3-sys`, `ngtcp2-sys`, `ngtcp2`, and `tokio-ngtcp2`. Set the GitHub
owner to `0x676e67`, the repository to `http3`, and the workflow filename to
`release-plz-ng.yml`. The workflow uses the repository's existing
`RELEASE_PLZ_TOKEN` for GitHub operations.
