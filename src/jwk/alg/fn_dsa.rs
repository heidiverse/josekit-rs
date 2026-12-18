use std::fmt;

use anyhow::{anyhow, bail};
use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, KeyPairGenerator, SigningKey, VerifyingKey,
    VerifyingKey1024, VerifyingKey512, DOMAIN_NONE, FN_DSA_LOGN_1024, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use rand_core::OsRng;
use serde_json::Value;
use zeroize::Zeroizing;

// The trait is renamed because this file defines its own `PublicKey` enum.
use crate::jwk::{Jwk, KeyPair, PublicKey as PublicKeyTrait};
use crate::{util, JoseError};

/// `fn-dsa` appends a 64-byte SHAKE256 hash of the public key to the private
/// key encoding the draft uses (`priv` in a JWK): 1345 vs 1281 bytes for
/// FN-DSA-512, 2369 vs 2305 for FN-DSA-1024. Strip it when writing a JWK,
/// re-append it (`fn_dsa::hashed_vrfykey_from_vrfykey(pub)`) when reading one.
const FN_DSA_HASHED_PUBLIC_KEY_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FnDsa {
    FnDsa512,
    FnDsa1024,
}

impl FnDsa {
    /// The degree on a logarithmic scale, as `fn-dsa` expects it (9 or 10).
    pub fn logn(&self) -> u32 {
        match self {
            FnDsa::FnDsa512 => FN_DSA_LOGN_512,
            FnDsa::FnDsa1024 => FN_DSA_LOGN_1024,
        }
    }

    /// The JOSE `alg` name (draft-ietf-cose-falcon-07, Table 2).
    pub fn name(&self) -> &'static str {
        match self {
            FnDsa::FnDsa512 => "FN-DSA-512",
            FnDsa::FnDsa1024 => "FN-DSA-1024",
        }
    }
}

impl fmt::Display for FnDsa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Holds the encoded signing key: `fn-dsa` keys need `&mut self` to sign and
/// are not `Clone`, so a fresh key is decoded for each signature.
///
/// The bytes are wiped from memory when the key is dropped (`Zeroizing`).
#[derive(Clone)]
pub enum PrivateKey {
    FnDsa512(Zeroizing<Vec<u8>>),
    FnDsa1024(Zeroizing<Vec<u8>>),
}

/// Never print key material: shows only the variant, as `PrivateKey(FnDsa512, ..)`.
/// Types holding a `PrivateKey` can then safely `#[derive(Debug)]`.
impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let variant = match self {
            PrivateKey::FnDsa512(_) => FnDsa::FnDsa512,
            PrivateKey::FnDsa1024(_) => FnDsa::FnDsa1024,
        };
        f.debug_tuple("PrivateKey")
            .field(&variant)
            .finish_non_exhaustive()
    }
}

impl PrivateKey {
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
        let mut sig;
        let signed = match self {
            PrivateKey::FnDsa512(encoded) => {
                let mut sk = fn_dsa::SigningKey512::decode(encoded)
                    .ok_or_else(|| anyhow!("Invalid FN-DSA-512 private key."))?;
                sig = vec![0u8; signature_size(sk.get_logn())];
                sk.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_RAW, msg, &mut sig)
            }
            PrivateKey::FnDsa1024(encoded) => {
                let mut sk = fn_dsa::SigningKey1024::decode(encoded)
                    .ok_or_else(|| anyhow!("Invalid FN-DSA-1024 private key."))?;
                sig = vec![0u8; signature_size(sk.get_logn())];
                sk.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_RAW, msg, &mut sig)
            }
        };
        signed.ok_or_else(|| anyhow!("FN-DSA signing failed."))?;
        Ok(sig)
    }

    /// Derive the public key from the private key.
    pub fn public_key(&self) -> Result<PublicKey, anyhow::Error> {
        match self {
            PrivateKey::FnDsa512(encoded) => PublicKey::from_bytes(
                &derive_public_key::<fn_dsa::SigningKey512>(encoded)?,
                FnDsa::FnDsa512,
            ),
            PrivateKey::FnDsa1024(encoded) => PublicKey::from_bytes(
                &derive_public_key::<fn_dsa::SigningKey1024>(encoded)?,
                FnDsa::FnDsa1024,
            ),
        }
    }
}

/// Decode an `fn-dsa` signing key of type `K` and return its encoded public key.
///
/// Generic over the key type so `sk` has one concrete type here, whichever
/// variant the caller picked.
fn derive_public_key<K: SigningKey>(encoded: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
    let sk = K::decode(encoded).ok_or_else(|| anyhow!("Invalid FN-DSA private key."))?;
    let mut pk = vec![0u8; fn_dsa::vrfy_key_size(sk.get_logn())];
    sk.to_verifying_key(&mut pk);
    Ok(pk)
}

/// Holds both forms of the public key: `key` is decoded once, when the key is
/// created, so verifying does not parse it again; `encoded` is kept for JWK
/// export, because `fn-dsa`'s `VerifyingKey` cannot be encoded back.
#[derive(Debug, Clone)]
pub enum PublicKey {
    FnDsa512 {
        encoded: Vec<u8>,
        key: VerifyingKey512,
    },
    FnDsa1024 {
        encoded: Vec<u8>,
        key: VerifyingKey1024,
    },
}

impl PublicKey {
    /// Create a public key from its encoded form (the bytes of `pub` in a JWK).
    ///
    /// Draft 5.2: the key MUST have the exact length for its variant, and
    /// keys failing the checks MUST be rejected. Decoding with the
    /// size-specific type also rejects malformed keys.
    pub fn from_bytes(pub_key: &[u8], variant: FnDsa) -> Result<Self, anyhow::Error> {
        let expected = vrfy_key_size(variant.logn());
        if pub_key.len() != expected {
            bail!(
                "An FN-DSA public key for {} must be {} bytes: {}",
                variant,
                expected,
                pub_key.len()
            );
        }
        let invalid = || anyhow!("Invalid FN-DSA public key for {}.", variant);
        Ok(match variant {
            FnDsa::FnDsa512 => PublicKey::FnDsa512 {
                key: VerifyingKey512::decode(pub_key).ok_or_else(invalid)?,
                encoded: pub_key.to_vec(),
            },
            FnDsa::FnDsa1024 => PublicKey::FnDsa1024 {
                key: VerifyingKey1024::decode(pub_key).ok_or_else(invalid)?,
                encoded: pub_key.to_vec(),
            },
        })
    }

    pub fn variant(&self) -> FnDsa {
        match self {
            PublicKey::FnDsa512 { .. } => FnDsa::FnDsa512,
            PublicKey::FnDsa1024 { .. } => FnDsa::FnDsa1024,
        }
    }

    /// The encoded public key (the bytes of `pub` in a JWK).
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            PublicKey::FnDsa512 { encoded, .. } | PublicKey::FnDsa1024 { encoded, .. } => encoded,
        }
    }

    pub fn verify_signature(&self, msg: &[u8], signature: &[u8]) -> Result<(), anyhow::Error> {
        let valid = match self {
            PublicKey::FnDsa512 { key, .. } => {
                key.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, msg)
            }
            PublicKey::FnDsa1024 { key, .. } => {
                key.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, msg)
            }
        };
        if valid {
            Ok(())
        } else {
            Err(anyhow!("Failed to verify signature"))
        }
    }
}

impl PublicKeyTrait for PublicKey {
    // The trait cannot return an error, so these fail loudly until an FN-DSA
    // OID / SPKI encoding is defined (draft-ietf-cose-falcon-07 has none).
    /// # Panics
    ///
    /// Always panics: draft-ietf-cose-falcon-07 defines no SPKI encoding
    /// for FN-DSA, and this trait method cannot return an error.
    fn to_der_public_key(&self) -> Vec<u8> {
        unimplemented!("draft-ietf-cose-falcon-07 defines no SPKI encoding for FN-DSA")
    }

    /// # Panics
    ///
    /// Always panics: draft-ietf-cose-falcon-07 defines no SPKI encoding
    /// for FN-DSA, and this trait method cannot return an error.
    fn to_pem_public_key(&self) -> Vec<u8> {
        unimplemented!("draft-ietf-cose-falcon-07 defines no SPKI encoding for FN-DSA")
    }

    fn to_jwk_public_key(&self) -> Jwk {
        let mut jwk = Jwk::new("AKP");
        jwk.set_algorithm(self.variant().name());
        jwk.set_parameter(
            "pub",
            Some(Value::String(util::encode_base64_urlsafe_nopad(
                self.as_bytes(),
            ))),
        )
        .expect("a string `pub` is always a valid JWK parameter");
        jwk
    }
}

/// `derive(Debug)` is safe: `PrivateKey`'s own `Debug` hides the key bytes.
#[derive(Debug, Clone)]
pub struct FnDsaKeyPair {
    private_key: PrivateKey,
    variant: FnDsa,
    algorithm: Option<String>,
    key_id: Option<String>,
}

impl FnDsaKeyPair {
    pub fn variant(&self) -> FnDsa {
        self.variant
    }

    pub fn set_algorithm(&mut self, value: Option<&str>) {
        self.algorithm = value.map(|val| val.to_string());
    }

    pub fn set_key_id(&mut self, key_id: Option<impl Into<String>>) {
        self.key_id = key_id.map(|val| val.into());
    }

    pub(crate) fn into_private_key(self) -> PrivateKey {
        self.private_key
    }

    /// Rebuild a key pair from a private key, e.g. to export a JWS signer's key.
    ///
    /// Crate-internal on purpose: `private_key` must come from a validated
    /// key pair (`generate` / `from_jwk`), because the JWK export relies on it
    /// having the full fn-dsa length.
    // Only used by the Kapun provider code so far.
    #[cfg_attr(not(feature = "kapun-provider"), allow(dead_code))]
    pub(crate) fn from_private_key(private_key: PrivateKey, key_id: Option<String>) -> Self {
        let variant = match &private_key {
            PrivateKey::FnDsa512(_) => FnDsa::FnDsa512,
            PrivateKey::FnDsa1024(_) => FnDsa::FnDsa1024,
        };
        FnDsaKeyPair {
            private_key,
            variant,
            algorithm: Some(variant.name().to_string()),
            key_id,
        }
    }

    /// Generate an FN-DSA key pair.
    pub fn generate(variant: FnDsa) -> Result<FnDsaKeyPair, JoseError> {
        match variant {
            FnDsa::FnDsa512 => {
                let mut sign_key = Zeroizing::new([0u8; sign_key_size(FN_DSA_LOGN_512)]);
                let mut vrfy_key = [0u8; vrfy_key_size(FN_DSA_LOGN_512)];
                let mut kg = fn_dsa::KeyPairGenerator512::default();
                kg.keygen(
                    FN_DSA_LOGN_512,
                    &mut OsRng,
                    &mut sign_key[..],
                    &mut vrfy_key,
                );
                Ok(FnDsaKeyPair {
                    private_key: PrivateKey::FnDsa512(Zeroizing::new(sign_key.to_vec())),
                    variant,
                    algorithm: None,
                    key_id: None,
                })
            }
            FnDsa::FnDsa1024 => {
                let mut sign_key = Zeroizing::new([0u8; sign_key_size(FN_DSA_LOGN_1024)]);
                let mut vrfy_key = [0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
                let mut kg = fn_dsa::KeyPairGenerator1024::default();
                kg.keygen(
                    FN_DSA_LOGN_1024,
                    &mut OsRng,
                    &mut sign_key[..],
                    &mut vrfy_key,
                );
                Ok(FnDsaKeyPair {
                    private_key: PrivateKey::FnDsa1024(Zeroizing::new(sign_key.to_vec())),
                    variant,
                    algorithm: None,
                    key_id: None,
                })
            }
        }
    }

    /// Read a key pair from a JWK of key type AKP (draft-ietf-cose-falcon-07,
    /// Section 4).
    pub fn from_jwk(jwk: &Jwk) -> Result<Self, JoseError> {
        (|| -> anyhow::Result<Self> {
            match jwk.key_type() {
                "AKP" => {}
                val => bail!("A parameter kty must be AKP: {}", val),
            };
            let r#priv: Zeroizing<Vec<u8>> = match jwk.parameter("priv") {
                Some(Value::String(val)) => {
                    Zeroizing::new(util::decode_base64_urlsafe_no_pad(val)?)
                }
                Some(_) => bail!("A parameter priv must be a string."),
                None => bail!("A parameter priv is required."),
            };

            // For AKP keys `alg` is the only thing that says which parameter
            // set the bytes belong to, so it is required (draft 5.2).
            let variant = match jwk.algorithm() {
                Some("FN-DSA-512") => FnDsa::FnDsa512,
                Some("FN-DSA-1024") => FnDsa::FnDsa1024,
                Some(val) => bail!("A parameter alg must be FN-DSA-512 or FN-DSA-1024: {}", val),
                None => bail!("A parameter alg is required for an FN-DSA key."),
            };

            let logn = variant.logn();

            // `pub` is a Rust keyword too, hence `r#pub`.
            let r#pub: Vec<u8> = match jwk.parameter("pub") {
                Some(Value::String(val)) => util::decode_base64_urlsafe_no_pad(val)?,
                Some(_) => bail!("A parameter pub must be a string."),
                None => bail!("A parameter pub is required."),
            };

            // Draft 5.2: keys MUST have the exact length for their variant.
            // Only lengths go into the errors, never key bytes.
            let pub_len = vrfy_key_size(logn);
            if r#pub.len() != pub_len {
                bail!(
                    "A parameter pub must be {} bytes for {}: {}",
                    pub_len,
                    variant,
                    r#pub.len()
                );
            }
            let priv_len = sign_key_size(logn) - FN_DSA_HASHED_PUBLIC_KEY_LEN;
            if r#priv.len() != priv_len {
                bail!(
                    "A parameter priv must be {} bytes for {}: {}",
                    priv_len,
                    variant,
                    r#priv.len()
                );
            }

            // fn-dsa's key format is the draft's private key followed by
            // SHAKE256(pub). `Zeroizing` only wipes the current buffer, so
            // allocate the full size up front: a reallocation would free the
            // old buffer, with a copy of `priv`, without wiping it.
            let mut encoded = Zeroizing::new(Vec::with_capacity(sign_key_size(logn)));
            encoded.extend_from_slice(&r#priv);
            encoded.extend_from_slice(&fn_dsa::hashed_vrfykey_from_vrfykey(&r#pub));

            // Decoding rejects malformed keys. Re-deriving the public key and
            // comparing it to `pub` rejects a `priv` paired with a different
            // key's `pub`, which fn-dsa would otherwise accept and then sign
            // against the wrong public-key hash.
            let derived_pub = match variant {
                FnDsa::FnDsa512 => derive_public_key::<fn_dsa::SigningKey512>(&encoded)?,
                FnDsa::FnDsa1024 => derive_public_key::<fn_dsa::SigningKey1024>(&encoded)?,
            };
            if derived_pub != r#pub {
                bail!("The parameters priv and pub do not belong to the same FN-DSA key.");
            }

            let private_key = match variant {
                FnDsa::FnDsa512 => PrivateKey::FnDsa512(encoded),
                FnDsa::FnDsa1024 => PrivateKey::FnDsa1024(encoded),
            };

            Ok(FnDsaKeyPair {
                private_key,
                variant,
                algorithm: jwk.algorithm().map(|val| val.to_string()),
                key_id: jwk.key_id().map(|val| val.to_string()),
            })
        })()
        .map_err(|err| JoseError::InvalidKeyFormat(err))
    }

    /// Not defined by draft-ietf-cose-falcon-07: there is no OID and no
    /// PKCS#8 encoding for FN-DSA yet.
    pub fn from_der(
        _input: impl AsRef<[u8]>,
        _variant: Option<FnDsa>,
    ) -> Result<FnDsaKeyPair, JoseError> {
        Err(JoseError::InvalidKeyFormat(anyhow!(
            "FN-DSA has no defined DER (PKCS#8) encoding yet."
        )))
    }

    /// Not defined by draft-ietf-cose-falcon-07: there is no OID and no
    /// PKCS#8 encoding for FN-DSA yet.
    pub fn from_pem(
        _input: impl AsRef<[u8]>,
        _variant: Option<FnDsa>,
    ) -> Result<FnDsaKeyPair, JoseError> {
        Err(JoseError::InvalidKeyFormat(anyhow!(
            "FN-DSA has no defined PEM (PKCS#8) encoding yet."
        )))
    }

    fn to_jwk(&self, private: bool, public: bool) -> Jwk {
        let mut jwk = Jwk::new("AKP");
        jwk.set_algorithm(self.variant.name());
        if let Some(val) = &self.key_id {
            jwk.set_key_id(val);
        }

        if private {
            let encoded = match &self.private_key {
                PrivateKey::FnDsa512(encoded) | PrivateKey::FnDsa1024(encoded) => encoded,
            };
            // `priv` uses the draft's encoding: fn-dsa's key without the
            // trailing 64-byte SHAKE256(pub). An FnDsaKeyPair is only built by
            // `generate` / `from_jwk`, so the key always has its full length.
            let draft_priv = &encoded[..encoded.len() - FN_DSA_HASHED_PUBLIC_KEY_LEN];
            jwk.set_parameter(
                "priv",
                Some(Value::String(util::encode_base64_urlsafe_nopad(draft_priv))),
            )
            .expect("a string `priv` is always a valid JWK parameter");
        }
        if public {
            // Cannot fail: `generate` / `from_jwk` validate the key.
            let public_key = self
                .private_key
                .public_key()
                .expect("FnDsaKeyPair always holds a valid FN-DSA key");
            jwk.set_parameter(
                "pub",
                Some(Value::String(util::encode_base64_urlsafe_nopad(
                    public_key.as_bytes(),
                ))),
            )
            .expect("a string `pub` is always a valid JWK parameter");
        }
        jwk
    }
}

impl KeyPair for FnDsaKeyPair {
    fn algorithm(&self) -> Option<&str> {
        self.algorithm.as_deref()
    }

    fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    // The trait cannot return an error, and returning an empty Vec (as
    // ML-DSA's `unwrap_or_default` does) would hide the problem, so these
    // fail loudly until an FN-DSA OID / SPKI / PKCS#8 encoding is defined.
    /// # Panics
    ///
    /// Always panics: draft-ietf-cose-falcon-07 defines no PKCS#8 encoding
    /// for FN-DSA, and this trait method cannot return an error.
    fn to_der_private_key(&self) -> Vec<u8> {
        unimplemented!("draft-ietf-cose-falcon-07 defines no PKCS#8 encoding for FN-DSA")
    }

    /// # Panics
    ///
    /// Always panics: draft-ietf-cose-falcon-07 defines no SPKI encoding
    /// for FN-DSA, and this trait method cannot return an error.
    fn to_der_public_key(&self) -> Vec<u8> {
        unimplemented!("draft-ietf-cose-falcon-07 defines no SPKI encoding for FN-DSA")
    }

    /// # Panics
    ///
    /// Always panics: draft-ietf-cose-falcon-07 defines no PKCS#8 encoding
    /// for FN-DSA, and this trait method cannot return an error.
    fn to_pem_private_key(&self) -> Vec<u8> {
        unimplemented!("draft-ietf-cose-falcon-07 defines no PKCS#8 encoding for FN-DSA")
    }

    /// # Panics
    ///
    /// Always panics: draft-ietf-cose-falcon-07 defines no SPKI encoding
    /// for FN-DSA, and this trait method cannot return an error.
    fn to_pem_public_key(&self) -> Vec<u8> {
        unimplemented!("draft-ietf-cose-falcon-07 defines no SPKI encoding for FN-DSA")
    }

    /// Includes `pub` as well as `priv`, like the draft's private JWK example
    /// (Appendix A.1.1): `from_jwk` needs both, because `priv` alone cannot be
    /// decoded without the SHAKE256(pub) suffix.
    fn to_jwk_private_key(&self) -> Jwk {
        self.to_jwk(true, true)
    }

    fn to_jwk_public_key(&self) -> Jwk {
        self.to_jwk(false, true)
    }

    fn to_jwk_key_pair(&self) -> Jwk {
        self.to_jwk(true, true)
    }

    fn box_clone(&self) -> Box<dyn KeyPair> {
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use serde_json::Value;

    use super::{FnDsa, FnDsaKeyPair, PrivateKey, PublicKey};
    use crate::jwk::{Jwk, KeyPair, PublicKey as PublicKeyTrait};
    use crate::{util, JoseError};

    const VARIANTS: [FnDsa; 2] = [FnDsa::FnDsa512, FnDsa::FnDsa1024];

    /// Decode a base64url string parameter of a JWK.
    fn decode_param(jwk: &Jwk, name: &str) -> Vec<u8> {
        match jwk.parameter(name) {
            Some(Value::String(val)) => util::decode_base64_urlsafe_no_pad(val).unwrap(),
            other => panic!("{} is not a string: {:?}", name, other),
        }
    }

    /// Return `jwk` with `name` set to the base64url encoding of `bytes`.
    fn with_param(jwk: &Jwk, name: &str, bytes: &[u8]) -> Result<Jwk> {
        let mut jwk = jwk.clone();
        let encoded = util::encode_base64_urlsafe_nopad(bytes);
        jwk.set_parameter(name, Some(Value::String(encoded)))?;
        Ok(jwk)
    }

    fn other_variant(variant: FnDsa) -> FnDsa {
        match variant {
            FnDsa::FnDsa512 => FnDsa::FnDsa1024,
            FnDsa::FnDsa1024 => FnDsa::FnDsa512,
        }
    }

    #[test]
    fn test_fn_dsa_jwk_round_trip() -> Result<()> {
        for variant in VARIANTS {
            let mut key_pair_1 = FnDsaKeyPair::generate(variant)?;
            key_pair_1.set_key_id(Some("key-1"));
            let jwk_key_pair_1 = key_pair_1.to_jwk_key_pair();

            assert_eq!(jwk_key_pair_1.key_type(), "AKP");
            assert_eq!(jwk_key_pair_1.algorithm(), Some(variant.name()));
            assert_eq!(jwk_key_pair_1.key_id(), Some("key-1"));
            // The draft's lengths: `priv` is fn-dsa's key without the
            // trailing 64-byte SHAKE256(pub).
            let (priv_len, pub_len) = match variant {
                FnDsa::FnDsa512 => (1281, 897),
                FnDsa::FnDsa1024 => (2305, 1793),
            };
            assert_eq!(decode_param(&jwk_key_pair_1, "priv").len(), priv_len);
            assert_eq!(decode_param(&jwk_key_pair_1, "pub").len(), pub_len);

            let key_pair_2 = FnDsaKeyPair::from_jwk(&jwk_key_pair_1)?;
            assert_eq!(key_pair_2.variant(), variant);
            assert_eq!(key_pair_2.algorithm(), Some(variant.name()));
            assert_eq!(key_pair_2.key_id(), Some("key-1"));
            assert_eq!(key_pair_2.to_jwk_key_pair(), jwk_key_pair_1);

            // The private JWK also carries `pub`, so it can be read back in.
            let jwk_private = key_pair_1.to_jwk_private_key();
            assert_eq!(jwk_private, jwk_key_pair_1);
            assert_eq!(
                FnDsaKeyPair::from_jwk(&jwk_private)?.to_jwk_key_pair(),
                jwk_key_pair_1
            );

            // The public JWK carries `pub` only.
            let jwk_public = key_pair_1.to_jwk_public_key();
            assert!(jwk_public.parameter("priv").is_none());
            assert_eq!(
                decode_param(&jwk_public, "pub"),
                decode_param(&jwk_key_pair_1, "pub")
            );
        }

        Ok(())
    }

    #[test]
    fn test_fn_dsa_sign_and_verify() -> Result<()> {
        let message = b"abcde12345";

        for variant in VARIANTS {
            let private_key = FnDsaKeyPair::generate(variant)?.into_private_key();
            let public_key = private_key.public_key()?;

            let signature = private_key.sign(message)?;
            assert_eq!(signature.len(), fn_dsa::signature_size(variant.logn()));
            public_key.verify_signature(message, &signature)?;

            assert!(public_key
                .verify_signature(b"abcde12346", &signature)
                .is_err());
            let mut tampered = signature.clone();
            tampered[signature.len() / 2] ^= 0x01;
            assert!(public_key.verify_signature(message, &tampered).is_err());
        }

        Ok(())
    }

    #[test]
    fn test_fn_dsa_public_key_from_bytes() -> Result<()> {
        for variant in VARIANTS {
            let key_pair = FnDsaKeyPair::generate(variant)?;
            let jwk_public = key_pair.to_jwk_public_key();
            let pub_key = decode_param(&jwk_public, "pub");

            // A valid key gives the same public JWK back.
            let public_key = PublicKey::from_bytes(&pub_key, variant)?;
            assert_eq!(public_key.to_jwk_public_key(), jwk_public);

            // Wrong variant, wrong lengths, malformed bytes.
            assert!(PublicKey::from_bytes(&pub_key, other_variant(variant)).is_err());
            assert!(PublicKey::from_bytes(&pub_key[..pub_key.len() - 1], variant).is_err());
            assert!(PublicKey::from_bytes(&[pub_key.clone(), vec![0]].concat(), variant).is_err());
            assert!(PublicKey::from_bytes(&[], variant).is_err());
            assert!(PublicKey::from_bytes(&vec![0xFF; pub_key.len()], variant).is_err());
        }

        Ok(())
    }

    #[test]
    fn test_fn_dsa_from_jwk_rejects_invalid_keys() -> Result<()> {
        for variant in VARIANTS {
            let key_pair = FnDsaKeyPair::generate(variant)?;
            let jwk = key_pair.to_jwk_key_pair();
            let r#priv = decode_param(&jwk, "priv");
            let r#pub = decode_param(&jwk, "pub");

            let mut invalid: Vec<(&str, Jwk)> = Vec::new();

            let mut wrong_kty = jwk.clone();
            wrong_kty.set_key_type("OKP");
            invalid.push(("wrong kty", wrong_kty));

            let mut no_alg = jwk.clone();
            no_alg.set_parameter("alg", None)?;
            invalid.push(("missing alg", no_alg));

            let mut ml_dsa_alg = jwk.clone();
            ml_dsa_alg.set_algorithm("ML-DSA-44");
            invalid.push(("ML-DSA alg", ml_dsa_alg));

            let mut swapped_alg = jwk.clone();
            swapped_alg.set_algorithm(other_variant(variant).name());
            invalid.push(("other FN-DSA alg", swapped_alg));

            let mut no_priv = jwk.clone();
            no_priv.set_parameter("priv", None)?;
            invalid.push(("missing priv (public JWK)", no_priv));

            let mut no_pub = jwk.clone();
            no_pub.set_parameter("pub", None)?;
            invalid.push(("missing pub", no_pub));

            let mut number_priv = jwk.clone();
            number_priv.set_parameter("priv", Some(Value::from(1)))?;
            invalid.push(("non-string priv", number_priv));

            let mut bad_base64 = jwk.clone();
            bad_base64.set_parameter("priv", Some(Value::String("not base64!".into())))?;
            invalid.push(("priv not base64url", bad_base64));

            invalid.push(("short priv", with_param(&jwk, "priv", &r#priv[1..])?));
            invalid.push(("short pub", with_param(&jwk, "pub", &r#pub[1..])?));

            // fn-dsa's own format (draft priv + SHAKE256(pub)) is not a valid
            // JWK `priv`.
            let full = key_pair.clone().into_private_key();
            let full = match &full {
                PrivateKey::FnDsa512(bytes) | PrivateKey::FnDsa1024(bytes) => bytes,
            };
            invalid.push(("fn-dsa-format priv", with_param(&jwk, "priv", full)?));

            invalid.push((
                "all-zero priv",
                with_param(&jwk, "priv", &vec![0; r#priv.len()])?,
            ));

            // `priv` of this key with `pub` of another key of the same size.
            let other_jwk = FnDsaKeyPair::generate(variant)?.to_jwk_key_pair();
            let other_pub = decode_param(&other_jwk, "pub");
            invalid.push(("pub of another key", with_param(&jwk, "pub", &other_pub)?));

            for (case, invalid_jwk) in invalid {
                match FnDsaKeyPair::from_jwk(&invalid_jwk) {
                    Err(JoseError::InvalidKeyFormat(_)) => {}
                    Err(err) => panic!("{} / {}: wrong error: {}", variant, case, err),
                    Ok(_) => panic!("{} / {}: accepted", variant, case),
                }
            }
        }

        Ok(())
    }

    #[test]
    fn test_fn_dsa_der_and_pem_are_unsupported() {
        let input = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        for variant in [None, Some(FnDsa::FnDsa512), Some(FnDsa::FnDsa1024)] {
            assert!(matches!(
                FnDsaKeyPair::from_der(input, variant),
                Err(JoseError::InvalidKeyFormat(_))
            ));
            assert!(matches!(
                FnDsaKeyPair::from_pem(input, variant),
                Err(JoseError::InvalidKeyFormat(_))
            ));
        }
    }

    #[test]
    fn test_fn_dsa_debug_does_not_leak_private_key() -> Result<()> {
        for variant in VARIANTS {
            let key_pair = FnDsaKeyPair::generate(variant)?;
            let private_key = key_pair.clone().into_private_key();
            let bytes = match &private_key {
                PrivateKey::FnDsa512(bytes) | PrivateKey::FnDsa1024(bytes) => bytes.clone(),
            };
            // A derived Debug on Vec<u8> would print "[89, 64, ...".
            let leaked_prefix = format!("{:?}", &bytes[..8]);
            let leaked_prefix = leaked_prefix.trim_end_matches(']');

            for printed in [
                format!("{:?}", key_pair),
                format!("{:#?}", key_pair),
                format!("{:?}", private_key),
            ] {
                assert!(
                    !printed.contains(leaked_prefix),
                    "Debug leaks key bytes: {}",
                    printed
                );
                assert!(printed.contains("PrivateKey("));
            }
        }

        Ok(())
    }
}
