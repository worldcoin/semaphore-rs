#![doc = include_str!("../README.md")]

mod circuit;
mod field;
pub mod hash;
pub mod identity;
pub mod poseidon_tree;
pub mod protocol;

// Export types
pub use crate::field::{hash_to_field, Field, MODULUS};

#[cfg(test)]
mod test {
    use std::thread::spawn;

    use crate::identity::Identity;
    use crate::poseidon_tree::LazyPoseidonTree;
    use crate::protocol::{
        generate_nullifier_hash, generate_proof, verify_proof, Proof, ProofError, TREE_DEPTH,
    };
    use crate::{hash_to_field, protocol, Field, MODULUS};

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
    fn test_field_serde() {
        let value = Field::from(0x1234_5678);
        let serialized = serde_json::to_value(value).unwrap();
        let deserialized: Field = serde_json::from_value(serialized).unwrap();
        assert_eq!(value, deserialized);
    }

    #[test]
    fn test_auth_flow() {
        let mut secret = *b"oh so secret";
        let id = Identity::from_secret(&mut secret[..], None);
        let signal_hash = hash_to_field(b"signal");
        let external_nullifier_hash = hash_to_field(b"appId");
        let nullifier_hash = generate_nullifier_hash(&id, external_nullifier_hash);

        let proof =
            protocol::authentication::generate_proof(&id, external_nullifier_hash, signal_hash)
                .unwrap();

        let success = protocol::authentication::verify_proof(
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
    fn test_rejects_non_canonical_inputs() {
        let member = member(b"hello");
        let result = generate_proof(
            &member.identity,
            &member.tree.proof(INDEX),
            MODULUS,
            Field::from(2),
        );
        assert!(matches!(result, Err(ProofError::ToFieldError(_))));

        let (proof, [root, nullifier, signal, external]) = prove(&member, b"appId", b"xxx");
        let result = verify_proof(root, nullifier, signal + MODULUS, external, &proof);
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
