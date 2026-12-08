# 🦀 semaphore-rs

Rust support library for using [semaphore](https://github.com/appliedzkp/semaphore). It's mostly a Rust rewrite of [zk-kit](https://github.com/appliedzkp/zk-kit), but just focuses on semaphore (for now) and still covers a much smaller scope. It proves a [Noir](https://noir-lang.org) port of the Semaphore circuit (`noir/semaphore`, tree depth 30) with [ProveKit](https://github.com/worldfnd/ProveKit).

## Usage

Add this line to your `cargo.toml`:

```toml
semaphore = { git = "https://github.com/worldcoin/semaphore-rs" }
```

## Building

Building compiles the circuit, so `nargo` 1.0.0-beta.26 must be on `PATH`: `noirup --version v1.0.0-beta.26`.

## Example

Example as in `src/lib.rs`, run with `cargo test`.

```rust,no_run
use semaphore_rs::{hash_to_field, Field, identity::Identity,
                poseidon_tree::LazyPoseidonTree, protocol::*};

// generate identity
let mut secret = *b"secret";
let id = Identity::from_secret(&mut secret, None);

// generate merkle tree
let leaf = Field::from(0);
let mut tree = LazyPoseidonTree::new(TREE_DEPTH, leaf).derived();
tree = tree.update(0, &id.commitment());

let merkle_proof = tree.proof(0);
let root = tree.root();

// change signal and external_nullifier here
let signal_hash = hash_to_field(b"xxx");
let external_nullifier_hash = hash_to_field(b"appId");

let nullifier_hash = generate_nullifier_hash(&id, external_nullifier_hash);

let proof = generate_proof(&id, &merkle_proof, external_nullifier_hash, signal_hash).unwrap();
let success = verify_proof(root, nullifier_hash, signal_hash, external_nullifier_hash, &proof).unwrap();

assert!(success);
```
