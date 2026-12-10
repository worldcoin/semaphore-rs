mod tests;

use poseidon::poseidon::bn254::{hash_1, hash_2};

global DEPTH: u32 = 30;

/// Proves that the identity's commitment is the leaf at `path_bits` in the tree with `root`, and
/// that `nullifier_hash` is its nullifier for `external_nullifier`. Public inputs keep the order of
/// the semaphore-rs 0.6 Groth16 circuit.
fn main(
    root: pub Field,
    nullifier_hash: pub Field,
    signal_hash: pub Field,
    external_nullifier: pub Field,
    identity_nullifier: Field,
    identity_trapdoor: Field,
    siblings: [Field; DEPTH],
    path_bits: [bool; DEPTH],
) {
    let commitment = identity_commitment(identity_nullifier, identity_trapdoor);
    assert(merkle_root(commitment, siblings, path_bits) == root, "root mismatch");
    assert(
        hash_2([external_nullifier, identity_nullifier]) == nullifier_hash,
        "nullifier hash mismatch",
    );
    // ProveKit rejects a public input no constraint uses, and Noir drops trivial constraints, so
    // bind `signal_hash` like circom's `signalHashSquared`.
    // Safety: constrained to `signal_hash * signal_hash` on the next line.
    let signal_hash_squared = unsafe { square(signal_hash) };
    assert_eq(signal_hash_squared, signal_hash * signal_hash);
}

fn identity_commitment(identity_nullifier: Field, identity_trapdoor: Field) -> Field {
    hash_1([hash_2([identity_nullifier, identity_trapdoor])])
}

/// `path_bits[i]` is true when the node at level `i` is a right child, like `Branch::Right`.
fn merkle_root(leaf: Field, siblings: [Field; DEPTH], path_bits: [bool; DEPTH]) -> Field {
    let mut node = leaf;
    for i in 0..DEPTH {
        let (left, right) = if path_bits[i] {
            (siblings[i], node)
        } else {
            (node, siblings[i])
        };
        node = hash_2([left, right]);
    }
    node
}

unconstrained fn square(x: Field) -> Field {
    x * x
}
