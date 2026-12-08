//! Proves the Semaphore circuit with ProveKit and checks the proof verifies against exactly the
//! statement it proves. The statement is computed with `semaphore-rs-poseidon`, not the circuit, so
//! a public input that is missing, reordered or computed differently fails the first `verify`. The
//! rejections then check that ProveKit binds every public input, which the circuit relies on.

use std::{path::Path, process::Command};

use ark_bn254::Fr;
use provekit_common::{
    InputMap, InputValue, NoirElement, NoirProof, NoirProofScheme, Prover, PublicInputs, Verifier,
};
use provekit_prover::Prove;
use provekit_r1cs_compiler::NoirProofSchemeBuilder as _;
use provekit_verifier::Verify;
use ruint::aliases::U256;
use semaphore_rs_poseidon::poseidon::{hash1, hash2};

const DEPTH: usize = 30;
/// Sets the first and last path bits, so both child orders are proven.
const LEAF_INDEX: u32 = 0b10_1100_1010_0011_0101_1100_1010_0111;
const PUBLIC_INPUTS: [&str; 4] = [
    "root",
    "nullifier_hash",
    "signal_hash",
    "external_nullifier",
];

fn compile_circuit() -> (Prover, Verifier) {
    let circuit_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../semaphore");
    let output = Command::new("nargo")
        .arg("compile")
        .current_dir(&circuit_dir)
        .output()
        .expect("`nargo` must be on PATH");
    assert!(
        output.status.success(),
        "nargo compile failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let scheme = NoirProofScheme::from_file(circuit_dir.join("target/semaphore.json"))
        .expect("ProveKit compiles the circuit");
    (
        Prover::from_noir_proof_scheme(scheme.clone()),
        Verifier::from_noir_proof_scheme(scheme),
    )
}

fn fr(value: U256) -> Fr {
    Fr::try_from(value).expect("value is a canonical field element")
}

fn field(value: U256) -> InputValue {
    InputValue::Field(NoirElement::from_repr(fr(value)))
}

/// Returns the circuit inputs for a member at `LEAF_INDEX`, and its public statement in the
/// order the circuit must expose it.
fn member() -> (InputMap, [Fr; 4]) {
    let identity_nullifier = hash1(U256::from(1));
    let identity_trapdoor = hash1(U256::from(2));
    let signal_hash = hash1(U256::from(3));
    let external_nullifier = hash1(U256::from(4));

    let mut node = hash1(hash2(identity_nullifier, identity_trapdoor));
    let mut siblings = Vec::with_capacity(DEPTH);
    let mut path_bits = Vec::with_capacity(DEPTH);
    for level in 0..DEPTH {
        let sibling = hash1(U256::from(100 + level));
        let is_right = (LEAF_INDEX >> level) & 1 == 1;
        node = if is_right {
            hash2(sibling, node)
        } else {
            hash2(node, sibling)
        };
        siblings.push(field(sibling));
        path_bits.push(field(U256::from(u8::from(is_right))));
    }
    let statement = [
        node,
        hash2(external_nullifier, identity_nullifier),
        signal_hash,
        external_nullifier,
    ];

    let mut inputs = InputMap::new();
    for (name, value) in PUBLIC_INPUTS.into_iter().zip(statement) {
        inputs.insert(name.into(), field(value));
    }
    inputs.insert("identity_nullifier".into(), field(identity_nullifier));
    inputs.insert("identity_trapdoor".into(), field(identity_trapdoor));
    inputs.insert("siblings".into(), InputValue::Vec(siblings));
    inputs.insert("path_bits".into(), InputValue::Vec(path_bits));
    (inputs, statement.map(fr))
}

/// Verifies `proof` against `statement` rather than the public inputs it carries.
fn verify(verifier: &Verifier, proof: &NoirProof, statement: [Fr; 4]) -> Result<(), String> {
    // `Verify::verify` consumes the verifier, so each check needs its own copy.
    let mut verifier = verifier.clone();
    let proof = NoirProof {
        public_inputs: PublicInputs::from_vec(statement.to_vec()),
        whir_r1cs_proof: proof.whir_r1cs_proof.clone(),
    };
    verifier.verify(&proof).map_err(|e| format!("{e:#}"))
}

#[test]
fn proof_verifies_only_against_its_statement() {
    provekit_common::register_ntt();
    let (prover, verifier) = compile_circuit();
    let (inputs, statement) = member();
    let proof = prover
        .prove(inputs)
        .expect("the member's inputs satisfy the circuit");

    verify(&verifier, &proof, statement).expect("the proof verifies against its statement");

    for (index, name) in PUBLIC_INPUTS.into_iter().enumerate() {
        let mut tampered = statement;
        tampered[index] += Fr::from(1);
        assert!(
            verify(&verifier, &proof, tampered).is_err(),
            "accepted {name} + 1"
        );
    }

    // The circuit only constrains the square of `signal_hash`, so this relies on ProveKit binding
    // the public input itself.
    let mut negated = statement;
    negated[2] = -negated[2];
    assert!(
        verify(&verifier, &proof, negated).is_err(),
        "accepted -signal_hash"
    );

    // The rejections above are only meaningful if `verify` still accepts the true statement.
    verify(&verifier, &proof, statement).expect("the proof still verifies against its statement");
}
