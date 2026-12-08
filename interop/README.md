# HTTP/3 Interop

Local interoperability tests for the `http3` QUIC client.
The suite has its own Cargo workspace and lockfile.

The tests run the same client against several HTTP/3 server backends:
ngtcp2/nghttp3, quiche, and tquic. The suite uses the bindings in `interop/crates/`
so the test server can tell nghttp3 which request stream IDs are valid for PRIORITY_UPDATE.

```bash
cargo test --manifest-path interop/Cargo.toml --locked
```

WebTransport coverage stays in the core `http3` tests for SETTINGS defaults,
extended CONNECT, and stream framing. Add third-party WebTransport interop tests when
both ngtcp2 and nghttp3 support WebTransport on their main branches.

The interop workflow also runs the real public-server checks. They are ignored
by default for local `cargo test` because they need external network access:

```bash
cargo test --manifest-path interop/Cargo.toml --locked --test client -- --ignored --nocapture --test-threads=1
```

Each backend runs the same response matrix: several status codes, empty and
large bodies, bounded concurrent requests, and QPACK SETTINGS combinations with
client/server dynamic tables enabled and disabled. The local matrix runs
client-side HTTP/3 GREASE for every backend. quiche and tquic also run
server-side GREASE cases; ngtcp2/nghttp3 is kept to its safe wrapper API and
currently has no server-side reserved HTTP/3 element hook.

The server helpers are expected to work on Windows and Unix-like hosts. The
native build scripts initialize the ngtcp2 and nghttp3 submodules in a Git
checkout and apply small MSVC build patches.
