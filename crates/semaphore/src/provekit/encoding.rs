//! The byte encoding of a [`Proof`] and its serde implementations.

use std::fmt;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use provekit_common::WhirR1CSProof;
use serde::de::{self, value::MapDeserializer, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use super::Proof;

const LEN_PREFIX: usize = size_of::<u32>();

/// Bytes that are not a [`Proof`] encoded by [`Proof::to_bytes`].
#[derive(Error, Debug, PartialEq, Eq)]
pub enum ProofDecodeError {
    #[error("the encoded proof is {0} bytes, shorter than its {LEN_PREFIX}-byte length prefix")]
    MissingLength(usize),
    #[error("the encoded proof declares a {declared}-byte narg string but has {available} bytes")]
    NargStringTooLong { declared: usize, available: usize },
}

impl Proof {
    /// Encodes the proof as `narg_string length (u32, little-endian) || narg_string || hints`.
    ///
    /// # Panics
    ///
    /// Panics if the narg string is 4 GiB or longer, which no Semaphore proof comes close to.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let WhirR1CSProof {
            narg_string, hints, ..
        } = &self.0;
        let narg_len = u32::try_from(narg_string.len()).expect("narg string shorter than 4 GiB");
        let mut bytes = Vec::with_capacity(LEN_PREFIX + narg_string.len() + hints.len());
        bytes.extend_from_slice(&narg_len.to_le_bytes());
        bytes.extend_from_slice(narg_string);
        bytes.extend_from_slice(hints);
        bytes
    }

    /// Decodes a proof encoded by [`Proof::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns a [`ProofDecodeError`] if the bytes are shorter than the length prefix, or than the
    /// narg string length it declares.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProofDecodeError> {
        let (prefix, rest) = bytes
            .split_first_chunk::<LEN_PREFIX>()
            .ok_or(ProofDecodeError::MissingLength(bytes.len()))?;
        let declared = u32::from_le_bytes(*prefix) as usize;
        if declared > rest.len() {
            return Err(ProofDecodeError::NargStringTooLong {
                declared,
                available: rest.len(),
            });
        }
        let (narg_string, hints) = rest.split_at(declared);
        Ok(Self(whir_proof(narg_string.to_vec(), hints.to_vec())))
    }
}

/// Builds a [`WhirR1CSProof`] without a struct literal, because the struct only has its `pattern`
/// field when provekit-common is built with debug assertions, which consumers usually turn off.
fn whir_proof(narg_string: Vec<u8>, hints: Vec<u8>) -> WhirR1CSProof {
    let empty = MapDeserializer::<_, de::value::Error>::new(
        [("narg_string", ""), ("hints", "")].into_iter(),
    );
    let mut proof = WhirR1CSProof::deserialize(empty).expect("empty fields decode");
    proof.narg_string = narg_string;
    proof.hints = hints;
    proof
}

impl Serialize for Proof {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bytes = self.to_bytes();
        if serializer.is_human_readable() {
            serializer.serialize_str(&STANDARD.encode(bytes))
        } else {
            serializer.serialize_bytes(&bytes)
        }
    }
}

impl<'de> Deserialize<'de> for Proof {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            deserializer.deserialize_str(ProofVisitor)
        } else {
            // ciborium's `deserialize_bytes` only reads byte strings that fit its scratch buffer.
            deserializer.deserialize_byte_buf(ProofVisitor)
        }
    }
}

struct ProofVisitor;

impl Visitor<'_> for ProofVisitor {
    type Value = Proof;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a ProveKit proof as base64 or bytes")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Proof, E> {
        let bytes = STANDARD.decode(value).map_err(E::custom)?;
        Proof::from_bytes(&bytes).map_err(E::custom)
    }

    fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<Proof, E> {
        Proof::from_bytes(value).map_err(E::custom)
    }
}

#[cfg(test)]
mod test {
    use proptest::prelude::*;

    use super::*;

    fn proof(narg_string: &[u8], hints: &[u8]) -> Proof {
        Proof(whir_proof(narg_string.to_vec(), hints.to_vec()))
    }

    fn parts(proof: &Proof) -> (&[u8], &[u8]) {
        (&proof.0.narg_string, &proof.0.hints)
    }

    #[test]
    fn test_layout() {
        let bytes = proof(&[1, 2, 3], &[4, 5]).to_bytes();
        assert_eq!(bytes, [3, 0, 0, 0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn test_json_is_one_base64_string() {
        let original = proof(&[1, 2, 3], &[0xff; 4]);
        let json = serde_json::to_string(&original).unwrap();
        assert_eq!(json, r#""AwAAAAECA/////8=""#);
        // Some JSON encoders escape `/`, which then reaches the visitor as an owned string.
        for json in [json.clone(), json.replace('/', "\\/")] {
            let decoded: Proof = serde_json::from_str(&json).unwrap();
            assert_eq!(parts(&decoded), parts(&original), "{json}");
        }
    }

    #[test]
    fn test_binary_is_the_bytes_and_a_length() {
        let original = proof(&[7; 300], &[8; 1000]);
        let encoded = postcard::to_allocvec(&original).unwrap();
        // postcard frames the byte string with a 2-byte varint length.
        assert_eq!(encoded.len(), original.to_bytes().len() + 2);
        let decoded: Proof = postcard::from_bytes(&encoded).unwrap();
        assert_eq!(parts(&decoded), parts(&original));
    }

    #[test]
    fn test_cbor_round_trip_at_proof_size() {
        let original = proof(&[7; 17_024], &[8; 268_360]);
        let mut encoded = Vec::new();
        ciborium::into_writer(&original, &mut encoded).unwrap();
        // A CBOR byte string of this length has a 5-byte header.
        assert_eq!(encoded.len(), original.to_bytes().len() + 5);
        let decoded: Proof = ciborium::from_reader(encoded.as_slice()).unwrap();
        assert_eq!(parts(&decoded), parts(&original));
    }

    #[test]
    fn test_rejects_malformed_input() {
        assert_eq!(
            Proof::from_bytes(&[3, 0, 0]).unwrap_err(),
            ProofDecodeError::MissingLength(3)
        );
        assert_eq!(
            Proof::from_bytes(&[3, 0, 0, 0, 1, 2]).unwrap_err(),
            ProofDecodeError::NargStringTooLong {
                declared: 3,
                available: 2
            }
        );
        for json in [
            r#""not base64!""#,
            r#""AwAA""#,
            r#"{"narg_string":"","hints":""}"#,
            "null",
        ] {
            assert!(
                serde_json::from_str::<Proof>(json).is_err(),
                "accepted {json}"
            );
        }
    }

    proptest! {
        #[test]
        fn test_bytes_round_trip(narg_string: Vec<u8>, hints: Vec<u8>) {
            let original = proof(&narg_string, &hints);
            let decoded = Proof::from_bytes(&original.to_bytes()).unwrap();
            prop_assert_eq!(parts(&decoded), (&narg_string[..], &hints[..]));
        }

        #[test]
        fn test_from_bytes_never_panics(bytes: Vec<u8>) {
            let _ = Proof::from_bytes(&bytes);
        }
    }
}
