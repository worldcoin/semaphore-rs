// Expected values come from semaphore-rs 0.6 and match its circom witness.
use super::{DEPTH, identity_commitment, main, merkle_root};
use poseidon::poseidon::bn254::{hash_1, hash_2};

global IDENTITY_NULLIFIER: Field =
    0x13b88c62fcc0c157185741f5ba9e291fbcc3a3ccce17c35e3866de5eafcc3eb3;
global IDENTITY_TRAPDOOR: Field =
    0x28db6d28c40c3bb9046fb927de3687d9ac9677312d0b3b06ab4c2e7cd9b91fd8;

struct Inputs {
    root: Field,
    nullifier_hash: Field,
    signal_hash: Field,
    external_nullifier: Field,
    identity_nullifier: Field,
    identity_trapdoor: Field,
    siblings: [Field; DEPTH],
    path_bits: [bool; DEPTH],
}

/// `Identity::from_secret(b"oh so secret")` at index 5 of a tree with 7 leaves.
fn membership() -> Inputs {
    let mut path_bits = [false; DEPTH];
    path_bits[0] = true;
    path_bits[2] = true;
    Inputs {
        root: 0x018ce7ff10b682dd1ba228f95e611f1c8592cb3d8fb45365d261ee2627866a42,
        nullifier_hash: 0x2332996154a7dffe08400b8030e9deb86c7f343ca905fd0850414f6767b677ef,
        signal_hash: 0x0010537c1131cd3f3903a4b2a61be9a331416afa5da19a5b0c18e81f0e9b3381,
        external_nullifier: 0x00fd3a1e9736c12a5d4a31f26362b577ccafbd523d358daf40cdc04d90e17f77,
        identity_nullifier: IDENTITY_NULLIFIER,
        identity_trapdoor: IDENTITY_TRAPDOOR,
        siblings: [
            0x07906c5589fb0f19aceecb954f1646baf6a32245624eec9baf622aa85b4b5e43,
            0x1c989eee72815de33d4234e1ac30759dffe6701fde8600ab0c03d617a01f8dc3,
            0x10f174fa2408991455411cb3d79987a3c3a6302c545aea035e1a82bb87caea76,
            0x18f43331537ee2af2e3d758d50f72106467c6eea50371dd528d57eb2b856d238,
            0x07f9d837cb17b0d36320ffe93ba52345f1b728571a568265caac97559dbc952a,
            0x2b94cf5e8746b3f5c9631f4c5df32907a699c58c94b2ad4d7b5cec1639183f55,
            0x2dee93c5a666459646ea7d22cca9e1bcfed71e6951b953611d11dda32ea09d78,
            0x078295e5a22b84e982cf601eb639597b8b0515a88cb5ac7fa8a4aabe3c87349d,
            0x2fa5e5f18f6027a6501bec864564472a616b2e274a41211a444cbe3a99f3cc61,
            0x0e884376d0d8fd21ecb780389e941f66e45e7acce3e228ab3e2156a614fcd747,
            0x1b7201da72494f1e28717ad1a52eb469f95892f957713533de6175e5da190af2,
            0x1f8d8822725e36385200c0b201249819a6e6e1e4650808b5bebc6bface7d7636,
            0x2c5d82f66c914bafb9701589ba8cfcfb6162b0a12acf88a8d0879a0471b5f85a,
            0x14c54148a0940bb820957f5adf3fa1134ef5c4aaa113f4646458f270e0bfbfd0,
            0x190d33b12f986f961e10c0ee44d8b9af11be25588cad89d416118e4bf4ebe80c,
            0x22f98aa9ce704152ac17354914ad73ed1167ae6596af510aa5b3649325e06c92,
            0x2a7c7c9b6ce5880b9f6f228d72bf6a575a526f29c66ecceef8b753d38bba7323,
            0x2e8186e558698ec1c67af9c14d463ffc470043c9c2988b954d75dd643f36b992,
            0x0f57c5571e9a4eab49e2c8cf050dae948aef6ead647392273546249d1c1ff10f,
            0x1830ee67b5fb554ad5f63d4388800e1cfe78e310697d46e43c9ce36134f72cca,
            0x2134e76ac5d21aab186c2be1dd8f84ee880a1e46eaf712f9d371b6df22191f3e,
            0x19df90ec844ebc4ffeebd866f33859b0c051d8c958ee3aa88f8f8df3db91a5b1,
            0x18cca2a66b5c0787981e69aefd84852d74af0e93ef4912b4648c05f722efe52b,
            0x2388909415230d1b4d1304d2d54f473a628338f2efad83fadf05644549d2538d,
            0x27171fb4a97b6cc0e9e8f543b5294de866a2af2c9c8d0b1d96e673e4529ed540,
            0x2ff6650540f629fd5711a0bc74fc0d28dcb230b9392583e5f8d59696dde6ae21,
            0x120c58f143d491e95902f7f5277778a2e0ad5168f6add75669932630ce611518,
            0x1f21feb70d3f21b07bf853d5e5db03071ec495a0a565a21da2d665d279483795,
            0x24be905fa71335e14c638cc0f66a8623a826e768068a9e968bb1a1dde18a72d2,
            0x0f8666b62ed17491c50ceadead57d4cd597ef3821d65c328744c74e553dac26d,
        ],
        path_bits,
    }
}

fn prove(inputs: Inputs) {
    main(
        inputs.root,
        inputs.nullifier_hash,
        inputs.signal_hash,
        inputs.external_nullifier,
        inputs.identity_nullifier,
        inputs.identity_trapdoor,
        inputs.siblings,
        inputs.path_bits,
    );
}

#[test]
fn poseidon_matches_circomlib() {
    assert_eq(hash_1([1]), 0x29176100eaa962bdc1fe6c654d6a3c130e96a4d1168b33848b897dc502820133);
    assert_eq(hash_2([1, 2]), 0x115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a);
}

#[test]
fn identity_commitment_matches_semaphore_rs() {
    assert_eq(
        identity_commitment(IDENTITY_NULLIFIER, IDENTITY_TRAPDOOR),
        0x2c5f87cffea75ca69d33436a804897b17e9eb3e26bca294dfa72b4626fdaa678,
    );
}

#[test]
fn accepts_a_member() {
    prove(membership());
}

/// `semaphore_rs::protocol::authentication`: the commitment alone at index 0 of an empty tree.
#[test]
fn accepts_authentication_tree() {
    let mut siblings = [0; DEPTH];
    for i in 1..DEPTH {
        siblings[i] = hash_2([siblings[i - 1], siblings[i - 1]]);
    }
    let commitment = identity_commitment(IDENTITY_NULLIFIER, IDENTITY_TRAPDOOR);
    let root = merkle_root(commitment, siblings, [false; DEPTH]);
    assert_eq(root, 0x0572950da7d15be9111844405267e2ff4c0826d2ec20dd1c294a4b5420fe8b13);

    prove(
        Inputs {
            root,
            nullifier_hash: 0x1b20f863650b24b25cf38c3a0e2f84fbad23138e1bfc869ecc8cda74cf6a7543,
            signal_hash: 0x0062357b294ca756256b576c5da68950c49d0d1823063551ffdcc1dad9d65a07,
            external_nullifier: 0x0060b7b08c688d13d66beecb51894949a8b638040060d6b581f90d777f6f6a73,
            identity_nullifier: IDENTITY_NULLIFIER,
            identity_trapdoor: IDENTITY_TRAPDOOR,
            siblings,
            path_bits: [false; DEPTH],
        },
    );
}

#[test(should_fail_with = "root mismatch")]
fn rejects_another_root() {
    let mut inputs = membership();
    inputs.root += 1;
    prove(inputs);
}

#[test(should_fail_with = "root mismatch")]
fn rejects_another_leaf_position() {
    let mut inputs = membership();
    inputs.path_bits[1] = true;
    prove(inputs);
}

#[test(should_fail_with = "root mismatch")]
fn rejects_another_sibling() {
    let mut inputs = membership();
    inputs.siblings[DEPTH - 1] += 1;
    prove(inputs);
}

#[test(should_fail_with = "root mismatch")]
fn rejects_another_trapdoor() {
    let mut inputs = membership();
    inputs.identity_trapdoor += 1;
    prove(inputs);
}

#[test(should_fail_with = "nullifier hash mismatch")]
fn rejects_another_nullifier_hash() {
    let mut inputs = membership();
    inputs.nullifier_hash += 1;
    prove(inputs);
}

#[test(should_fail_with = "nullifier hash mismatch")]
fn rejects_another_external_nullifier() {
    let mut inputs = membership();
    inputs.external_nullifier += 1;
    prove(inputs);
}
