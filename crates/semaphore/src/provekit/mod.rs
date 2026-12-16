//! The ProveKit backend: proves the Noir circuit in `noir/semaphore`, at tree depth
//! [`TREE_DEPTH`]. Identities, trees and nullifier hashes are the same as in [`crate::protocol`].

use acvm::{
    acir::native_types::WitnessMap,
    pwg::{ACVMStatus, ACVM},
};
use ark_bn254::Fr;
use bn254_blackbox_solver::Bn254BlackBoxSolver;
use provekit_common::{InputMap, InputValue, NoirElement, NoirProof, Prover, PublicInputs};
use provekit_prover::Prove;
use provekit_verifier::Verify;
use semaphore_rs_poseidon::{poseidon::hash2, Poseidon};
use semaphore_rs_trees::{Branch, InclusionProof};
use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::identity::Identity;
use crate::protocol::generate_nullifier_hash;
use crate::Field;

pub mod authentication;
mod circuit;

/// The Merkle tree depth of the circuit.
pub const TREE_DEPTH: usize = 30;

/// A ProveKit proof of a Semaphore statement.
///
/// Serde encodes it as one opaque string, ProveKit's [`NoirProof::encode`] form. Its public inputs
/// are ignored: [`verify_proof`] checks the proof against the statement it is given.
#[derive(Clone, Debug)]
pub struct Proof(NoirProof);

impl Serialize for Proof {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let encoded = self.0.encode().map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&encoded)
    }
}

impl<'de> Deserialize<'de> for Proof {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        NoirProof::decode(&encoded)
            .map(Self)
            .map_err(|e| D::Error::custom(format!("{e:#}")))
    }
}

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

/// Generates a semaphore proof with ProveKit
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
    Ok(Proof(proof))
}

/// Verifies a given ProveKit semaphore proof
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
        whir_r1cs_proof: proof.0.whir_r1cs_proof.clone(),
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
    // Every value is checked before it is hashed: Poseidon panics on one that is not a field element.
    let identity_nullifier = noir_field(identity.nullifier)?;
    let identity_trapdoor = noir_field(identity.trapdoor)?;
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
        siblings.push(noir_field(sibling)?);
        root = if is_right {
            hash2(sibling, root)
        } else {
            hash2(root, sibling)
        };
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
    inputs.insert("identity_nullifier".into(), identity_nullifier);
    inputs.insert("identity_trapdoor".into(), identity_trapdoor);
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

#[cfg(test)]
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
        let proof = generate_proof(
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
        verify_proof(root, nullifier, signal, external, proof).expect("inputs are field elements")
    }

    #[test]
    fn test_auth_flow() {
        let mut secret = *b"oh so secret";
        let id = Identity::from_secret(&mut secret[..], None);
        let signal_hash = hash_to_field(b"signal");
        let external_nullifier_hash = hash_to_field(b"appId");
        let nullifier_hash = generate_nullifier_hash(&id, external_nullifier_hash);

        let proof =
            authentication::generate_proof(&id, external_nullifier_hash, signal_hash).unwrap();

        let success = authentication::verify_proof(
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
        let encoded = proof.0.encode().unwrap();
        let json = serde_json::to_string(&proof).unwrap();
        assert_eq!(json, format!("\"{encoded}\""));
        let decoded: Proof = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.0.encode().unwrap(), encoded);
        assert!(verify(&decoded, statement));
        let from_value: Proof =
            serde_json::from_value(serde_json::to_value(&proof).unwrap()).unwrap();
        assert_eq!(from_value.0.encode().unwrap(), encoded);

        for malformed in [
            r#""not a proof""#,
            r#""AQID""#,
            r#"{"narg_string":"","hints":""}"#,
        ] {
            assert!(
                serde_json::from_str::<Proof>(malformed).is_err(),
                "accepted {malformed}"
            );
        }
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
        let proof = generate_proof(&outsider, &merkle_proof, Field::from(1), Field::from(2))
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
        let result = generate_proof(&identity, &tree.proof(0), Field::from(1), Field::from(2));
        assert!(matches!(result, Err(ProofError::UnsupportedDepth(16))));
    }

    #[test]
    fn test_rejects_non_canonical_public_inputs() {
        let member = member(b"hello");
        let merkle_proof = member.tree.proof(INDEX);
        for [external, signal] in [[MODULUS, Field::from(2)], [Field::from(1), MODULUS]] {
            let result = generate_proof(&member.identity, &merkle_proof, external, signal);
            assert!(matches!(result, Err(ProofError::ToFieldError(_))));
        }

        let (proof, statement) = prove(&member, b"appId", b"xxx");
        for index in 0..statement.len() {
            let mut inputs = statement;
            inputs[index] += MODULUS;
            let [root, nullifier, signal, external] = inputs;
            let result = verify_proof(root, nullifier, signal, external, &proof);
            assert!(
                matches!(result, Err(ProofError::ToFieldError(_))),
                "accepted input {index} + MODULUS"
            );
        }

        let [_, nullifier, signal, external] = statement;
        let result = authentication::verify_proof(MODULUS, nullifier, signal, external, &proof);
        assert!(matches!(result, Err(ProofError::ToFieldError(_))));
    }

    /// Poseidon panics on a value that is not a field element, so each must be rejected before
    /// it is hashed.
    #[test]
    fn test_rejects_non_canonical_private_inputs() {
        let member = member(b"hello");
        fn generate(
            identity: &Identity,
            merkle_proof: &InclusionProof<Poseidon>,
        ) -> Result<Proof, ProofError> {
            generate_proof(identity, merkle_proof, Field::from(1), Field::from(2))
        }

        // U256 deserialization does not check the field modulus. Index 5 starts with a right
        // child, then a left one, so both orders are covered.
        for level in 0..2 {
            let mut json = serde_json::to_value(member.tree.proof(INDEX)).unwrap();
            let branch = json[level].as_object_mut().unwrap();
            let sibling = branch.values_mut().next().unwrap();
            *sibling = serde_json::to_value(MODULUS).unwrap();
            let merkle_proof: InclusionProof<Poseidon> = serde_json::from_value(json).unwrap();
            let result = generate(&member.identity, &merkle_proof);
            assert!(
                matches!(result, Err(ProofError::ToFieldError(_))),
                "accepted sibling {level}"
            );
        }

        let merkle_proof = member.tree.proof(INDEX);
        for identity in [
            Identity {
                nullifier: MODULUS,
                ..member.identity.clone()
            },
            Identity {
                trapdoor: MODULUS,
                ..member.identity.clone()
            },
        ] {
            let result = generate(&identity, &merkle_proof);
            assert!(matches!(result, Err(ProofError::ToFieldError(_))));
        }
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
