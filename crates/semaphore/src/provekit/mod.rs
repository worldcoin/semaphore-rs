//! The ProveKit backend: proves the Noir circuit in `noir/semaphore`, at tree depth
//! [`TREE_DEPTH`]. Identities, trees and nullifier hashes are the same as in [`crate::protocol`].

use acvm::{
    acir::native_types::WitnessMap,
    pwg::{ACVMStatus, ACVM},
};
use ark_bn254::Fr;
use bn254_blackbox_solver::Bn254BlackBoxSolver;
use provekit_common::{
    file::FileFormat, InputMap, InputValue, NoirElement, NoirProof, PublicInputs, WhirR1CSProof,
};
use provekit_prover::Prove;
use provekit_verifier::Verify;
use semaphore_rs_poseidon::{poseidon::hash2, Poseidon};
use semaphore_rs_trees::{Branch, InclusionProof};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::identity::Identity;
use crate::protocol::generate_nullifier_hash;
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
    #[error("invalid ProveKit prover or verifier file: {0}")]
    InvalidKey(String),
}

/// The circuit's ProveKit prover: a `.pkp` file.
#[derive(Clone)]
pub struct Prover(provekit_common::Prover);

/// The circuit's ProveKit verifier: a `.pkv` file.
#[derive(Clone)]
pub struct Verifier(provekit_common::Verifier);

fn load_key<T: FileFormat>(bytes: &[u8]) -> Result<T, ProofError> {
    provekit_common::register_ntt();
    provekit_common::file::deserialize(bytes).map_err(|e| ProofError::InvalidKey(format!("{e:#}")))
}

impl Prover {
    /// Loads a prover from the bytes of a `.pkp` file compiled from `noir/semaphore`.
    ///
    /// # Errors
    ///
    /// Returns [`ProofError::InvalidKey`] if the bytes are not a ProveKit prover.
    pub fn from_bytes(pkp: &[u8]) -> Result<Self, ProofError> {
        load_key(pkp).map(Self)
    }

    /// Returns the prover embedded at build time, loading it on first use.
    #[cfg(feature = "embed-provekit-prover")]
    pub fn embedded() -> &'static Self {
        static PROVER: once_cell::sync::Lazy<Prover> = once_cell::sync::Lazy::new(|| {
            Prover::from_bytes(include_bytes!(concat!(env!("OUT_DIR"), "/semaphore.pkp")))
                .expect("the embedded prover is valid")
        });
        &PROVER
    }

    /// Generates a semaphore proof with ProveKit
    ///
    /// # Errors
    ///
    /// Returns a [`ProofError`] if an input is not a field element, the Merkle proof does not
    /// have depth [`TREE_DEPTH`], or the inputs do not satisfy the circuit.
    pub fn generate_proof(
        &self,
        identity: &Identity,
        merkle_proof: &InclusionProof<Poseidon>,
        external_nullifier_hash: Field,
        signal_hash: Field,
    ) -> Result<Proof, ProofError> {
        let inputs = circuit_inputs(identity, merkle_proof, external_nullifier_hash, signal_hash)?;
        let witness = solve_witness(&self.0, &inputs)?;
        // Proving consumes the prover.
        let proof = self
            .0
            .clone()
            .prove_with_witness(witness)
            .map_err(|e| ProofError::ProvingError(format!("{e:#}")))?;
        Ok(Proof(proof.whir_r1cs_proof))
    }
}

impl Verifier {
    /// Loads a verifier from the bytes of a `.pkv` file compiled from `noir/semaphore`.
    ///
    /// # Errors
    ///
    /// Returns [`ProofError::InvalidKey`] if the bytes are not a ProveKit verifier.
    pub fn from_bytes(pkv: &[u8]) -> Result<Self, ProofError> {
        load_key(pkv).map(Self)
    }

    /// Returns the verifier embedded at build time, loading it on first use.
    #[cfg(feature = "embed-provekit-verifier")]
    pub fn embedded() -> &'static Self {
        static VERIFIER: once_cell::sync::Lazy<Verifier> = once_cell::sync::Lazy::new(|| {
            Verifier::from_bytes(include_bytes!(concat!(env!("OUT_DIR"), "/semaphore.pkv")))
                .expect("the embedded verifier is valid")
        });
        &VERIFIER
    }

    /// Verifies a given ProveKit semaphore proof
    ///
    /// Returns `Ok(false)` for any proof that does not prove this statement, including a
    /// malformed one: ProveKit reports both the same way.
    ///
    /// # Errors
    ///
    /// Returns a [`ProofError`] if a public input is not a field element.
    pub fn verify_proof(
        &self,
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
        // Verifying consumes the verifier.
        Ok(self.0.clone().verify(&proof).is_ok())
    }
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
    prover: &provekit_common::Prover,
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

#[cfg(test)]
mod key_tests {
    use super::*;

    #[test]
    fn test_rejects_invalid_keys() {
        assert!(matches!(
            Prover::from_bytes(b"not a key"),
            Err(ProofError::InvalidKey(_))
        ));
        assert!(matches!(
            Verifier::from_bytes(b"not a key"),
            Err(ProofError::InvalidKey(_))
        ));
    }
}

#[cfg(all(
    test,
    feature = "embed-provekit-prover",
    feature = "embed-provekit-verifier"
))]
mod tests {
    use std::thread::spawn;

    use super::*;
    use crate::poseidon_tree::LazyPoseidonTree;
    use crate::{hash_to_field, MODULUS};

    /// A member at index 5 of a tree with 7 leaves, so the path has both child orders.
    struct Member {
        identity: Identity,
        tree: LazyPoseidonTree,
    }

    const INDEX: usize = 5;

    fn member(secret: &[u8]) -> Member {
        let mut secret = secret.to_vec();
        let identity = Identity::from_secret(&mut secret, None);
        let mut tree = LazyPoseidonTree::new(TREE_DEPTH, Field::from(0)).derived();
        for i in 0..7u8 {
            let mut other = vec![b'm', i];
            tree = tree.update(
                i.into(),
                &Identity::from_secret(&mut other, None).commitment(),
            );
        }
        tree = tree.update(INDEX, &identity.commitment());
        Member { identity, tree }
    }

    /// Returns the statement `[root, nullifier_hash, signal_hash, external_nullifier_hash]`.
    fn prove(member: &Member, external_nullifier: &[u8], signal: &[u8]) -> (Proof, [Field; 4]) {
        let signal_hash = hash_to_field(signal);
        let external_nullifier_hash = hash_to_field(external_nullifier);
        let proof = Prover::embedded()
            .generate_proof(
                &member.identity,
                &member.tree.proof(INDEX),
                external_nullifier_hash,
                signal_hash,
            )
            .expect("a member can prove");
        let nullifier_hash = generate_nullifier_hash(&member.identity, external_nullifier_hash);
        (
            proof,
            [
                member.tree.root(),
                nullifier_hash,
                signal_hash,
                external_nullifier_hash,
            ],
        )
    }

    fn verify(proof: &Proof, [root, nullifier, signal, external]: [Field; 4]) -> bool {
        Verifier::embedded()
            .verify_proof(root, nullifier, signal, external, proof)
            .expect("inputs are field elements")
    }

    #[test]
    fn test_auth_flow() {
        let mut secret = *b"oh so secret";
        let id = Identity::from_secret(&mut secret[..], None);
        let signal_hash = hash_to_field(b"signal");
        let external_nullifier_hash = hash_to_field(b"appId");
        let nullifier_hash = generate_nullifier_hash(&id, external_nullifier_hash);

        let proof = Prover::embedded()
            .generate_authentication_proof(&id, external_nullifier_hash, signal_hash)
            .unwrap();

        let success = Verifier::embedded()
            .verify_authentication_proof(
                id.commitment(),
                nullifier_hash,
                signal_hash,
                external_nullifier_hash,
                &proof,
            )
            .unwrap();
        assert!(success);
    }

    #[test]
    fn test_proof_verifies_only_its_statement() {
        let (proof, statement) = prove(&member(b"hello"), b"appId", b"xxx");
        assert!(verify(&proof, statement));

        for index in 0..statement.len() {
            let mut tampered = statement;
            tampered[index] += Field::from(1);
            assert!(!verify(&proof, tampered), "accepted input {index} + 1");
        }
        // The circuit only constrains the square of the signal hash, which its negation shares.
        let mut negated = statement;
        negated[2] = MODULUS - negated[2];
        assert!(!verify(&proof, negated), "accepted the negated signal hash");
    }

    #[test]
    fn test_proof_serde_round_trip() {
        let (proof, statement) = prove(&member(b"hello"), b"appId", b"xxx");
        let json = serde_json::to_string(&proof).unwrap();
        let proof: Proof = serde_json::from_str(&json).unwrap();
        assert!(verify(&proof, statement));
    }

    #[test]
    fn test_rejects_another_proof() {
        let (proof, _) = prove(&member(b"hello"), b"appId", b"xxx");
        let (_, statement) = prove(&member(b"secret"), b"test", b"signal");
        assert!(!verify(&proof, statement));
    }

    #[test]
    fn test_rejects_a_non_member() {
        let Member { tree, .. } = member(b"hello");
        let mut secret = *b"not a member";
        let outsider = Identity::from_secret(&mut secret, None);
        // The outsider's commitment with a member's path does not lead to the tree's root.
        let merkle_proof = tree.proof(INDEX);
        let proof = Prover::embedded()
            .generate_proof(&outsider, &merkle_proof, Field::from(1), Field::from(2))
            .expect("the circuit computes the root from the outsider's commitment");
        let nullifier_hash = generate_nullifier_hash(&outsider, Field::from(1));
        assert!(!verify(
            &proof,
            [tree.root(), nullifier_hash, Field::from(2), Field::from(1)]
        ));
    }

    #[test]
    fn test_rejects_another_depth() {
        let mut secret = *b"hello";
        let identity = Identity::from_secret(&mut secret, None);
        let tree = LazyPoseidonTree::new(16, Field::from(0)).derived();
        let result = Prover::embedded().generate_proof(
            &identity,
            &tree.proof(0),
            Field::from(1),
            Field::from(2),
        );
        assert!(matches!(result, Err(ProofError::UnsupportedDepth(16))));
    }

    #[test]
    fn test_rejects_non_canonical_inputs() {
        let member = member(b"hello");
        let result = Prover::embedded().generate_proof(
            &member.identity,
            &member.tree.proof(INDEX),
            MODULUS,
            Field::from(2),
        );
        assert!(matches!(result, Err(ProofError::ToFieldError(_))));

        let (proof, [root, nullifier, signal, external]) = prove(&member, b"appId", b"xxx");
        let result =
            Verifier::embedded().verify_proof(root, nullifier, signal + MODULUS, external, &proof);
        assert!(matches!(result, Err(ProofError::ToFieldError(_))));
    }

    #[test]
    fn test_parallel_proving() {
        let a = spawn(|| prove(&member(b"hello"), b"appId", b"xxx"));
        let b = spawn(|| prove(&member(b"secret"), b"test", b"signal"));
        for handle in [a, b] {
            let (proof, statement) = handle.join().unwrap();
            assert!(verify(&proof, statement));
        }
    }
}
