use acvm::{
    acir::native_types::WitnessMap,
    pwg::{ACVMStatus, ACVM},
};
use ark_bn254::Fr;
use bn254_blackbox_solver::Bn254BlackBoxSolver;
use provekit_common::{
    InputMap, InputValue, NoirElement, NoirProof, Prover, PublicInputs, WhirR1CSProof,
};
use provekit_prover::Prove;
use provekit_verifier::Verify;
use semaphore_rs_poseidon::{poseidon::hash2, Poseidon};
use semaphore_rs_trees::{Branch, InclusionProof};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::circuit;
use crate::identity::Identity;
use crate::Field;

pub mod authentication;

/// The Merkle tree depth of the circuit.
pub const TREE_DEPTH: usize = 30;

/// A ProveKit proof of a Semaphore statement.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Proof(WhirR1CSProof);

#[derive(Error, Debug)]
pub enum ProofError {
    #[error("unsupported tree depth {0}, the circuit has depth {TREE_DEPTH}")]
    UnsupportedDepth(usize),
    #[error("Error converting public input: {0}")]
    ToFieldError(#[from] ruint::ToFieldError),
    /// For example, the identity is not the leaf the Merkle proof is for.
    #[error("the inputs do not satisfy the circuit")]
    UnsatisfiedConstraints,
    #[error("Error producing witness: {0}")]
    WitnessError(&'static str),
    #[error("Error producing proof: {0}")]
    ProvingError(String),
}

/// Preloads the verifier to skip the lazy loading at first verification.
pub fn warmup_for_verification() {
    circuit::warmup_verifier();
}

/// Generates the nullifier hash
#[must_use]
pub fn generate_nullifier_hash(identity: &Identity, external_nullifier: Field) -> Field {
    hash2(external_nullifier, identity.nullifier)
}

/// Generates a semaphore proof
///
/// # Errors
///
/// Returns a [`ProofError`] if an input is not a field element, the Merkle proof does not have
/// depth [`TREE_DEPTH`], or the inputs do not satisfy the circuit.
pub fn generate_proof(
    identity: &Identity,
    merkle_proof: &InclusionProof<Poseidon>,
    external_nullifier_hash: Field,
    signal_hash: Field,
) -> Result<Proof, ProofError> {
    let inputs = circuit_inputs(identity, merkle_proof, external_nullifier_hash, signal_hash)?;
    let prover = circuit::prover();
    let witness = solve_witness(&prover, &inputs)?;
    let proof = prover
        .prove_with_witness(witness)
        .map_err(|e| ProofError::ProvingError(format!("{e:#}")))?;
    Ok(Proof(proof.whir_r1cs_proof))
}

/// Verifies a given semaphore proof
///
/// Returns `Ok(false)` for any proof that does not prove this statement, including a malformed
/// one: ProveKit reports both the same way.
///
/// # Errors
///
/// Returns a [`ProofError`] if a public input is not a field element.
pub fn verify_proof(
    root: Field,
    nullifier_hash: Field,
    signal_hash: Field,
    external_nullifier_hash: Field,
    proof: &Proof,
) -> Result<bool, ProofError> {
    let mut public_inputs = Vec::with_capacity(4);
    for input in [root, nullifier_hash, signal_hash, external_nullifier_hash] {
        public_inputs.push(Fr::try_from(input)?);
    }
    let proof = NoirProof {
        public_inputs: PublicInputs::from_vec(public_inputs),
        whir_r1cs_proof: proof.0.clone(),
    };
    Ok(circuit::verifier().verify(&proof).is_ok())
}

fn noir_field(value: Field) -> Result<InputValue, ProofError> {
    Ok(InputValue::Field(NoirElement::from_repr(Fr::try_from(
        value,
    )?)))
}

/// Builds the inputs of the circuit's `main`, computing its public `root` and `nullifier_hash`.
fn circuit_inputs(
    identity: &Identity,
    merkle_proof: &InclusionProof<Poseidon>,
    external_nullifier_hash: Field,
    signal_hash: Field,
) -> Result<InputMap, ProofError> {
    let depth = merkle_proof.0.len();
    if depth != TREE_DEPTH {
        return Err(ProofError::UnsupportedDepth(depth));
    }
    // Checked before hashing: Poseidon panics on a value that is not a field element.
    let external_nullifier = noir_field(external_nullifier_hash)?;
    let signal_hash = noir_field(signal_hash)?;

    let mut root = identity.commitment();
    let mut siblings = Vec::with_capacity(TREE_DEPTH);
    let mut path_bits = Vec::with_capacity(TREE_DEPTH);
    for branch in &merkle_proof.0 {
        let (sibling, is_right) = match branch {
            Branch::Left(sibling) => (*sibling, false),
            Branch::Right(sibling) => (*sibling, true),
        };
        root = if is_right {
            hash2(sibling, root)
        } else {
            hash2(root, sibling)
        };
        siblings.push(noir_field(sibling)?);
        path_bits.push(noir_field(Field::from(u8::from(is_right)))?);
    }

    let mut inputs = InputMap::new();
    inputs.insert("root".into(), noir_field(root)?);
    inputs.insert(
        "nullifier_hash".into(),
        noir_field(generate_nullifier_hash(identity, external_nullifier_hash))?,
    );
    inputs.insert("signal_hash".into(), signal_hash);
    inputs.insert("external_nullifier".into(), external_nullifier);
    inputs.insert("identity_nullifier".into(), noir_field(identity.nullifier)?);
    inputs.insert("identity_trapdoor".into(), noir_field(identity.trapdoor)?);
    inputs.insert("siblings".into(), InputValue::Vec(siblings));
    inputs.insert("path_bits".into(), InputValue::Vec(path_bits));
    Ok(inputs)
}

/// Solves the witness with ACVM directly, so proving does not need `nargo`. Errors never include
/// witness values: they are private inputs.
fn solve_witness(
    prover: &Prover,
    inputs: &InputMap,
) -> Result<WitnessMap<NoirElement>, ProofError> {
    let initial_witness = prover
        .witness_generator
        .abi()
        .encode(inputs, None)
        .map_err(|_| ProofError::WitnessError("the inputs do not match the circuit ABI"))?;
    let [circuit] = prover.program.functions.as_slice() else {
        return Err(ProofError::WitnessError(
            "expected a single-function circuit",
        ));
    };

    let mut acvm = ACVM::new(
        &Bn254BlackBoxSolver,
        &circuit.opcodes,
        initial_witness,
        &prover.program.unconstrained_functions,
        &circuit.assert_messages,
    );
    match acvm.solve() {
        ACVMStatus::Solved => Ok(acvm.finalize()),
        ACVMStatus::Failure(_) => Err(ProofError::UnsatisfiedConstraints),
        ACVMStatus::InProgress
        | ACVMStatus::RequiresForeignCall(_)
        | ACVMStatus::RequiresAcirCall(_) => Err(ProofError::WitnessError(
            "the circuit requires a foreign or ACIR call",
        )),
    }
}
