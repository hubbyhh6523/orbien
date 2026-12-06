# Fuzzing the ClientHello parser (#9)

The SNI parser (`orbien_core::tls::extract_sni_from_client_hello_bytes`)
is fed arbitrary bytes here; it must never panic, loop forever, or
allocate beyond its 64 KiB reassembly cap.

Run (needs nightly + cargo-fuzz):

```sh
cargo install cargo-fuzz
cargo fuzz run sni -- -max_total_time=60
```

Seeds in `corpus/sni/` are the golden captures from
`core/src/tls/testdata/` (real ClientHellos from openssl, curl, Python
and rustls). CI runs the same command for 60 s on nightly.
