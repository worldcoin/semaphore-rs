use crate::{
    identity::Identity,
    protocol::authentication::{authentication_merkle_proof, authentication_root},
    provekit::{Proof, ProofError, TREE_DEPTH},
    Field,
};

pub fn generate_proof(
    identity: &Identity,
    ext_nullifier_hash: Field,
    signal_hash: Field,
) -> Result<Proof, ProofError> {
    let merkle_proof = authentication_merkle_proof(TREE_DEPTH);
    super::generate_proof(identity, &merkle_proof, ext_nullifier_hash, signal_hash)
}

pub fn verify_proof(
    id_commitment: Field,
    nullifier_hash: Field,
    signal_hash: Field,
    ext_nullifier_hash: Field,
    proof: &Proof,
) -> Result<bool, ProofError> {
    // Checked before hashing: Poseidon panics on a value that is not a field element.
    ark_bn254::Fr::try_from(id_commitment)?;
    let root = authentication_root(TREE_DEPTH, id_commitment);
    super::verify_proof(root, nullifier_hash, signal_hash, ext_nullifier_hash, proof)
}
