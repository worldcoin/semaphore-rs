//! Writes the ProveKit prover and verifier in `assets/30` from the compiled Noir circuit.
//!
//! Run `nargo compile` in `noir/semaphore` with nargo 1.0.0-beta.26 first. CI regenerates the keys
//! and fails if they differ from the committed ones.

use std::path::Path;

use provekit_common::{NoirProofScheme, Prover, Verifier};
use provekit_r1cs_compiler::NoirProofSchemeBuilder as _;

fn main() -> Result<(), String> {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let circuit = crate_dir.join("noir/semaphore/target/semaphore.json");
    let scheme = NoirProofScheme::from_file(&circuit)
        .map_err(|e| format!("cannot read {}: {e:#}", circuit.display()))?;
    let assets = crate_dir.join("assets/30");
    provekit_common::file::write(
        &Prover::from_noir_proof_scheme(scheme.clone()),
        &assets.join("semaphore.pkp"),
    )
    .map_err(|e| format!("cannot write the prover: {e:#}"))?;
    provekit_common::file::write(
        &Verifier::from_noir_proof_scheme(scheme),
        &assets.join("semaphore.pkv"),
    )
    .map_err(|e| format!("cannot write the verifier: {e:#}"))?;
    Ok(())
}
