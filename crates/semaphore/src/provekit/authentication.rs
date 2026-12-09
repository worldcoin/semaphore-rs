use crate::{
    identity::Identity,
    protocol::authentication::{authentication_merkle_proof, authentication_root},
    provekit::{Proof, ProofError, Prover, Verifier, TREE_DEPTH},
    Field,
};

impl Prover {
    /// Proves membership of an authentication tree: a tree with only `identity`, at index 0.
    ///
    /// # Errors
    ///
    /// See [`Prover::generate_proof`].
    pub fn generate_authentication_proof(
        &self,
        identity: &Identity,
        ext_nullifier_hash: Field,
        signal_hash: Field,
    ) -> Result<Proof, ProofError> {
        let merkle_proof = authentication_merkle_proof(TREE_DEPTH);
        self.generate_proof(identity, &merkle_proof, ext_nullifier_hash, signal_hash)
    }
}

impl Verifier {
    /// Verifies a proof from [`Prover::generate_authentication_proof`].
    ///
    /// # Errors
    ///
    /// See [`Verifier::verify_proof`].
    pub fn verify_authentication_proof(
        &self,
        id_commitment: Field,
        nullifier_hash: Field,
        signal_hash: Field,
        ext_nullifier_hash: Field,
        proof: &Proof,
    ) -> Result<bool, ProofError> {
        let root = authentication_root(TREE_DEPTH, id_commitment);
        self.verify_proof(root, nullifier_hash, signal_hash, ext_nullifier_hash, proof)
    }
}
