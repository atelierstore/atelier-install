# isideload, for rootshell

[isideload](https://github.com/nab138/isideload) 0.5.2 by Nicholas Sharp (nab138), MIT (`LICENSE`), as published on crates.io, with the changes below so that it runs as a WASI Preview 1 program in rootshell, for `atelier-install` (`../..`). The published manifest is `Cargo.toml.orig`; `Cargo.toml` is this copy's.

rootshell's programs have one thread and no async runtime, and rootshell does TLS and name lookups for them (`rootshell_socket_tls_connect_host`). reqwest and tokio-tungstenite need tokio's sockets, which WASI Preview 1 doesn't have, and the browser build's replacements need a browser. So:

- **HTTP** (`src/http.rs`, new): a small HTTP/1.1 client with reqwest's API as isideload uses it (`Client`, `RequestBuilder`, `Response`, the `http` crate's headers), on a connection the program hands it with `isideload::http::set_connector`: rootshell's TLS for `atelier-install`. One request per connection, redirects followed as reqwest follows them, bodies by length, chunked or to the end, gzipped or deflated as the server says: it asks for nothing compressed, but Apple's developer services gzip their answers all the same. Without a connector, plain HTTP goes through the system's sockets and HTTPS fails.
- **The anisette servers' WebSocket** (`src/anisette/remote_v3/websocket.rs`): tungstenite's blocking WebSocket on a connection from the same connector, in place of tokio-tungstenite and ws_stream_wasm.
- **Gone**: reqwest, reqwest-middleware and its proxy middleware (`src/auth/middleware.rs`), rustls, the keyring storage (`src/util/keyring_storage.rs`), the `tokio-mt` feature, and reqwest's error formatter in `init()`. A proxy, for the web build, still prefixes each link.
- **Unpacking the IPA** (`src/sideload/application.rs`): zip's `extract` only knows directory entries on Unix and Windows, and on WASI makes a file of each, so the next entry inside one fails. This copy unpacks entry by entry through isideload's VFS, refuses symbolic links and entries that would land outside the folder, and writes a megabyte at a time.
- **zip 9** (`Cargo.toml`), in place of 8.3, as the program uses, for the fixes in how it reads archives. An entry's name can fail to read in 9, so the unpacking reads it once, up front.
- **Uploads**: AFC chunks of 1 MB, as on any computer, unless the `wasm` feature (a browser's) asks for the small ones.
- **Signing** (`Cargo.toml`): apple-codesign-quick from `../apple-codesign-quick`, which checks in with rootshell as it hashes (see its README).
- **Codes by text** (`src/auth/apple_account.rs`): an account that takes its codes by text got two texts, with different codes. The first came, it seems, when isideload asks for the trusted numbers (`GET /auth`), and the second when it asks for a text (`PUT /auth/verify/phone`). When Apple's answer with the trusted numbers says in full that a code was texted, in the shape of its answer for a challenge that's still active, this copy asks for that code and sends no second text. Otherwise it's as published, and `ResendCode` asks for another text as before. The answer's field names, without the numbers, reach the program as `TwoFactorCallbackParams::first_answer`, for its log.
- **Apple's sign-in changes of December 2026** (`src/auth/grandslam.rs`, `src/anisette/mod.rs`): isideload's own fix, from its 1.0.1 and 1.0.2 (nab138/isideload 629759e, 476ca11 and d5c6e65, 26 Dec 2026). Since 25 Dec Apple answers a password sign-in that doesn't name the app it comes from with -20970, whatever the Apple ID, so every request to GrandSlam names Xcode (`X-Apple-Client-App-Name`, `X-Apple-I-Client-Bundle-Id`) and the client-provided data says so too (`capp`). Since 22 Dec Apple refuses most new anisette machines with -29004, "possible environment mismatch", and a Mac's serial number (`X-Apple-I-SRL-NO`) fixed it for iloader 2.4.7. 1.0.1 also renames the key the anisette state is kept under, so that every machine is made again; this copy doesn't, as a kept sign-in's token goes with its machine. The program makes a new machine for a server only when Apple refuses it (`../../src/route.rs`).
- **Tests** for the HTTP client, the WebSocket, the unpacking and the codes by text.

Everything else is as published. On WASI, apple-codesign-quick's rayon runs on the one thread, and its memmap2 falls back to reading the file. Signed under wasmtime, Atelier's IPA comes out byte for byte as signed natively.

```sh
cargo test --manifest-path vendor/isideload/Cargo.toml   # from the workspace's root
```

It's a member of the workspace, for its tests.
