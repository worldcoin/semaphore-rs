use crate::{
    identity::Identity,
    protocol::{Proof, ProofError, TREE_DEPTH},
    Field,
};
use semaphore_rs_poseidon::poseidon::hash2;
use semaphore_rs_trees::{Branch, InclusionProof};

fn empty_hashes() -> Vec<Field> {
    let mut empty = Vec::with_capacity(TREE_DEPTH);
    let mut hash = Field::from(0);

    for _ in 0..TREE_DEPTH {
        empty.push(hash);
        hash = hash2(hash, hash);
    }

    empty
}

fn authentication_merkle_proof() -> InclusionProof<semaphore_rs_poseidon::Poseidon> {
    InclusionProof(empty_hashes().into_iter().map(Branch::Left).collect())
}

fn authentication_root(id_commitment: Field) -> Field {
    empty_hashes().into_iter().fold(id_commitment, hash2)
}

pub fn generate_proof(
    identity: &Identity,
    ext_nullifier_hash: Field,
    signal_hash: Field,
) -> Result<Proof, ProofError> {
    let merkle_proof = authentication_merkle_proof();
    super::generate_proof(identity, &merkle_proof, ext_nullifier_hash, signal_hash)
}

pub fn verify_proof(
    id_commitment: Field,
    nullifier_hash: Field,
    signal_hash: Field,
    ext_nullifier_hash: Field,
    proof: &Proof,
) -> Result<bool, ProofError> {
    let root = authentication_root(id_commitment);
    super::verify_proof(root, nullifier_hash, signal_hash, ext_nullifier_hash, proof)
}

#[cfg(test)]
mod tests {
    use crate::{hash_to_field, identity::Identity, protocol::generate_nullifier_hash};

    use super::*;

    /// Validates the generate/verify round-trip for the authentication API.
    #[test]
    fn test_round_trip() {
        let mut secret = *b"test secret seed";
        let id = Identity::from_secret(&mut secret, None);

        let signal_hash = hash_to_field(b"signal");
        let external_nullifier_hash = hash_to_field(b"app_id");
        let nullifier_hash = generate_nullifier_hash(&id, external_nullifier_hash);

        let proof = generate_proof(&id, external_nullifier_hash, signal_hash)
            .expect("proof generation should succeed");

        let valid = verify_proof(
            id.commitment(),
            nullifier_hash,
            signal_hash,
            external_nullifier_hash,
            &proof,
        )
        .expect("proof verification should succeed");

        assert!(valid);
    }
}
