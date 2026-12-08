//! The ProveKit prover and verifier that `build.rs` compiles from the Noir circuit.

use once_cell::sync::Lazy;
use provekit_common::{file::FileFormat, Prover, Verifier};

static PROVER: Lazy<Prover> =
    Lazy::new(|| load(include_bytes!(concat!(env!("OUT_DIR"), "/semaphore.pkp"))));
static VERIFIER: Lazy<Verifier> =
    Lazy::new(|| load(include_bytes!(concat!(env!("OUT_DIR"), "/semaphore.pkv"))));

fn load<T: FileFormat>(bytes: &[u8]) -> T {
    provekit_common::file::deserialize(bytes)
        .unwrap_or_else(|e| panic!("the embedded circuit artifact is invalid: {e:#}"))
}

/// Returns a prover for one proof: proving consumes it.
pub fn prover() -> Prover {
    provekit_common::register_ntt();
    PROVER.clone()
}

/// Returns a verifier for one proof: verifying consumes it.
pub fn verifier() -> Verifier {
    provekit_common::register_ntt();
    VERIFIER.clone()
}

pub fn warmup_verifier() {
    Lazy::force(&VERIFIER);
}
