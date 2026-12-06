#![no_main]
use libfuzzer_sys::fuzz_target;
use orbien_core::tls::extract_sni_from_client_hello_bytes;

// The ClientHello parser must never panic, loop forever, or allocate
// beyond its size cap on arbitrary input. Seeds are the golden
// captures in corpus/sni/ (real ClientHellos, see
// core/src/tls/testdata/README.md).
fuzz_target!(|data: &[u8]| {
    let _ = extract_sni_from_client_hello_bytes(data);
});
