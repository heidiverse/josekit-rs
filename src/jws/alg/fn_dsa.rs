//! FN-DSA (Falcon) JWS algorithms, following draft-ietf-cose-falcon-07
//! (<https://datatracker.ietf.org/doc/draft-ietf-cose-falcon/07/>).
//!
//! Scope, as defined by the draft:
//! - `alg` names "FN-DSA-512" / "FN-DSA-1024", JWK key type "AKP".
//! - Pure mode only: no pre-hash signing (no HashFN-DSA identifiers exist).
//! - JWK keys only: the draft defines no OID, SPKI or PKCS#8 encoding, so
//!   the DER/PEM constructors return `JoseError::InvalidKeyFormat` until one
//!   exists. The `PublicKeyTrait` DER/PEM exports cannot return an error and
//!   panic instead.

use std::fmt::{self, Display};
use std::ops::Deref;

use anyhow::bail;
#[cfg(feature = "kapun-provider")]
use kapun_crypto_provider::{KeyEncoding, Metadata, Signer, Signing, Verifier, Verifying};
use serde_json::Value;

use crate::jwk::alg::fn_dsa::{FnDsa, FnDsaKeyPair, PrivateKey, PublicKey};
use crate::jwk::{Jwk, PublicKey as PublicKeyTrait};
use crate::jws::{JwsAlgorithm, JwsSigner, JwsVerifier};
use crate::{util, JoseError};

#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum FndsaAlgorithm {
    /// FN-DSA-512 (NIST security level I)
    FnDSA512,
    /// FN-DSA-1024 (NIST security level V)
    FnDSA1024,
}

impl FndsaAlgorithm {
    /// Generate an FN-DSA key pair.
    pub fn generate_key_pair(&self) -> Result<FnDsaKeyPair, JoseError> {
        let mut keypair = FnDsaKeyPair::generate(self.variant())?;
        keypair.set_algorithm(Some(self.name()));
        Ok(keypair)
    }

    /// Return a signer from a private key formatted as a JWK of AKP type.
    pub fn signer_from_jwk(&self, jwk: &Jwk) -> Result<FndsaJwsSigner, JoseError> {
        (|| -> anyhow::Result<FndsaJwsSigner> {
            match jwk.key_use() {
                Some(val) if val == "sig" => {}
                None => {}
                Some(val) => bail!("A parameter use must be sig: {}", val),
            }
            if !jwk.is_for_key_operation("sign") {
                bail!("A parameter key_ops must contains sign.");
            }
            match jwk.algorithm() {
                Some(val) if val == self.name() => {}
                Some(val) => bail!("A parameter alg must be {} but is {}", self.name(), val),
                None => {}
            }
            let keypair = FnDsaKeyPair::from_jwk(jwk)?;
            match keypair.variant() {
                val if val == self.variant() => {}
                _ => {
                    bail!(
                        "Mismatching key variant: Got {} but expected {}",
                        keypair.variant(),
                        self.variant()
                    )
                }
            }
            let sk = keypair.into_private_key();
            let key_id = jwk.key_id().map(|val| val.to_string());
            Ok(FndsaJwsSigner {
                algorithm: self.clone(),
                private_key: sk,
                key_id: key_id,
            })
        })()
        .map_err(JoseError::InvalidKeyFormat)
    }

    /// Return a verifier from a public key formatted as a JWK of AKP type.
    pub fn verifier_from_jwk(&self, jwk: &Jwk) -> Result<FndsaJwsVerifier, JoseError> {
        (|| -> anyhow::Result<FndsaJwsVerifier> {
            match jwk.key_type() {
                val if val == "AKP" => {}
                val => bail!("A parameter kty must be AKP: {}", val),
            }

            match jwk.key_use() {
                Some(val) if val == "sig" => {}
                None => {}
                Some(val) => bail!("A parameter use must be sig: {}", val),
            }
            if !jwk.is_for_key_operation("verify") {
                bail!("A parameter key_ops must contain verify.");
            }
            match jwk.algorithm() {
                Some(val) if val == self.name() => {}
                Some(val) => bail!("A parameter alg must be {} but is {}", self.name(), val),
                None => {}
            }
            let r#pub = match jwk.parameter("pub") {
                Some(Value::String(val)) => util::decode_base64_urlsafe_no_pad(val)?,
                Some(_) => bail!("A parameter pub must be a string."),
                None => bail!("A parameter pub is required."),
            };

            let public_key = PublicKey::from_bytes(&r#pub, self.variant())?;
            let key_id = jwk.key_id().map(|val| val.to_string());

            Ok(FndsaJwsVerifier {
                algorithm: self.clone(),
                public_key,
                key_id,
            })
        })()
        .map_err(JoseError::InvalidKeyFormat)
    }

    /// Not available yet: draft-ietf-cose-falcon-07 defines no PKCS#8
    /// encoding, so this always returns `JoseError::InvalidKeyFormat`.
    pub fn key_pair_from_der(&self, input: impl AsRef<[u8]>) -> Result<FnDsaKeyPair, JoseError> {
        FnDsaKeyPair::from_der(input, Some(self.variant()))
    }

    /// Not available yet: draft-ietf-cose-falcon-07 defines no PKCS#8
    /// encoding, so this always returns `JoseError::InvalidKeyFormat`.
    pub fn key_pair_from_pem(&self, input: impl AsRef<[u8]>) -> Result<FnDsaKeyPair, JoseError> {
        FnDsaKeyPair::from_pem(input, Some(self.variant()))
    }

    /// Not available yet: draft-ietf-cose-falcon-07 defines no PKCS#8
    /// encoding, so this always returns `JoseError::InvalidKeyFormat`.
    pub fn signer_from_der(&self, input: impl AsRef<[u8]>) -> Result<FndsaJwsSigner, JoseError> {
        let key_pair = self.key_pair_from_der(input)?;
        Ok(FndsaJwsSigner {
            algorithm: *self,
            private_key: key_pair.into_private_key(),
            key_id: None,
        })
    }

    /// Not available yet: draft-ietf-cose-falcon-07 defines no PKCS#8
    /// encoding, so this always returns `JoseError::InvalidKeyFormat`.
    pub fn signer_from_pem(&self, input: impl AsRef<[u8]>) -> Result<FndsaJwsSigner, JoseError> {
        let key_pair = self.key_pair_from_pem(input)?;
        Ok(FndsaJwsSigner {
            algorithm: *self,
            private_key: key_pair.into_private_key(),
            key_id: None,
        })
    }

    /// Not available yet: draft-ietf-cose-falcon-07 defines no SPKI
    /// encoding, so this always returns `JoseError::InvalidKeyFormat`.
    pub fn verifier_from_der(
        &self,
        _input: impl AsRef<[u8]>,
    ) -> Result<FndsaJwsVerifier, JoseError> {
        Err(JoseError::InvalidKeyFormat(anyhow::anyhow!(
            "FN-DSA has no defined DER (SPKI) encoding yet."
        )))
    }

    /// Not available yet: draft-ietf-cose-falcon-07 defines no SPKI
    /// encoding, so this always returns `JoseError::InvalidKeyFormat`.
    pub fn verifier_from_pem(
        &self,
        _input: impl AsRef<[u8]>,
    ) -> Result<FndsaJwsVerifier, JoseError> {
        Err(JoseError::InvalidKeyFormat(anyhow::anyhow!(
            "FN-DSA has no defined PEM (SPKI) encoding yet."
        )))
    }

    fn variant(&self) -> FnDsa {
        match self {
            FndsaAlgorithm::FnDSA512 => FnDsa::FnDsa512,
            FndsaAlgorithm::FnDSA1024 => FnDsa::FnDsa1024,
        }
    }
}

impl JwsAlgorithm for FndsaAlgorithm {
    fn name(&self) -> &str {
        self.variant().name()
    }

    fn box_clone(&self) -> Box<dyn JwsAlgorithm> {
        Box::new(self.clone())
    }
}

impl Display for FndsaAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Deref for FndsaAlgorithm {
    type Target = dyn JwsAlgorithm;

    fn deref(&self) -> &Self::Target {
        self
    }
}

/// `derive(Debug)` is safe: `PrivateKey`'s own `Debug` hides the key bytes.
#[derive(Debug, Clone)]
pub struct FndsaJwsSigner {
    algorithm: FndsaAlgorithm,
    private_key: PrivateKey,
    key_id: Option<String>,
}

impl FndsaJwsSigner {
    pub fn set_key_id(&mut self, value: impl Into<String>) {
        self.key_id = Some(value.into())
    }

    pub fn remove_key_id(&mut self) {
        self.key_id = None
    }
}

impl JwsSigner for FndsaJwsSigner {
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        &self.algorithm
    }

    fn key_id(&self) -> Option<&str> {
        match &self.key_id {
            Some(val) => Some(val.as_ref()),
            None => None,
        }
    }

    fn signature_len(&self) -> usize {
        // 666 / 1280 bytes (draft Table 1).
        fn_dsa::signature_size(self.algorithm.variant().logn())
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JoseError> {
        (|| -> anyhow::Result<Vec<u8>> { self.private_key.sign(message) })()
            .map_err(|err| JoseError::InvalidSignature(err))
    }

    // `sign_prehashed` is deliberately not overridden: the default returns
    // an "unsupported" error, and the draft defines pure mode only.

    fn box_clone(&self) -> Box<dyn JwsSigner> {
        Box::new(self.clone())
    }
}

impl Deref for FndsaJwsSigner {
    type Target = dyn JwsSigner;

    fn deref(&self) -> &Self::Target {
        self
    }
}

#[derive(Debug, Clone)]
pub struct FndsaJwsVerifier {
    algorithm: FndsaAlgorithm,
    public_key: PublicKey,
    key_id: Option<String>,
}

impl FndsaJwsVerifier {
    pub fn set_key_id(&mut self, value: impl Into<String>) {
        self.key_id = Some(value.into())
    }

    pub fn remove_key_id(&mut self) {
        self.key_id = None
    }
}

impl PublicKeyTrait for FndsaJwsVerifier {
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
        let mut jwk = PublicKeyTrait::to_jwk_public_key(&self.public_key);
        jwk.set_algorithm(self.algorithm.name());
        if let Some(key_id) = &self.key_id {
            jwk.set_key_id(key_id);
        }
        jwk
    }
}

impl JwsVerifier for FndsaJwsVerifier {
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        &self.algorithm
    }

    fn key_id(&self) -> Option<&str> {
        match &self.key_id {
            Some(val) => Some(val.as_ref()),
            None => None,
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), JoseError> {
        (|| -> anyhow::Result<()> {
            if !self
                .public_key
                .verify_signature(&message, &signature)
                .is_ok()
            {
                bail!("The signature does not match.");
            }
            Ok(())
        })()
        .map_err(|err| JoseError::InvalidSignature(err))
    }

    fn verify_prehashed(&self, _message: &[u8], _signature: &[u8]) -> Result<(), JoseError> {
        // Overridden on purpose: the default would call `verify` and treat the
        // hash as a raw message, which is not a defined FN-DSA mode
        // (draft-ietf-cose-falcon-07 specifies pure mode only).
        Err(JoseError::UnsupportedSignatureAlgorithm(anyhow::anyhow!(
            "{} does not support pre-hashed verification",
            self.algorithm.name()
        )))
    }

    fn box_clone(&self) -> Box<dyn JwsVerifier> {
        Box::new(self.clone())
    }
}

impl Deref for FndsaJwsVerifier {
    type Target = dyn JwsVerifier;

    fn deref(&self) -> &Self::Target {
        self
    }
}

// --- Kapun crypto provider (only with the `kapun-provider` feature) ---
//
// With that feature, `JwsSigner` / `JwsVerifier` require Kapun's `Signer` /
// `Verifier`. All `KeyEncoding` and `Metadata` methods default to `None`, so
// the DER/PEM (`*_pkcs8_*`, `*_spki_*`) and `kapun_oid` methods are left out
// on purpose: `None` is the correct answer while FN-DSA has no OID.

#[cfg(feature = "kapun-provider")]
impl KeyEncoding for FndsaJwsSigner {
    fn kapun_private_jwk(&self) -> Option<String> {
        // Includes `pub` as well as `priv`, like the draft's private JWK
        // example (Appendix A.1.1); `from_jwk` needs both to re-import it.
        let key_pair =
            FnDsaKeyPair::from_private_key(self.private_key.clone(), self.key_id.clone());
        Some(crate::jwk::KeyPair::to_jwk_key_pair(&key_pair).to_string())
    }

    fn kapun_public_jwk(&self) -> Option<String> {
        let public_key = self.private_key.public_key().ok()?;
        let mut jwk = PublicKeyTrait::to_jwk_public_key(&public_key);
        jwk.set_algorithm(self.algorithm.name());
        if let Some(key_id) = &self.key_id {
            jwk.set_key_id(key_id);
        }
        Some(jwk.to_string())
    }
}

#[cfg(feature = "kapun-provider")]
impl KeyEncoding for FndsaJwsVerifier {
    fn kapun_public_jwk(&self) -> Option<String> {
        Some(PublicKeyTrait::to_jwk_public_key(self).to_string())
    }
}

#[cfg(feature = "kapun-provider")]
impl Signing for FndsaJwsSigner {
    fn kapun_sign(&self, data: Vec<u8>) -> Result<Vec<u8>, kapun_crypto_provider::SigningProblem> {
        self.sign(&data)
            .map_err(|_| kapun_crypto_provider::SigningProblem::SigningFailed)
    }

    fn kapun_sign_hash(
        &self,
        hash: Vec<u8>,
    ) -> Result<Vec<u8>, kapun_crypto_provider::SigningProblem> {
        // Always an error: the draft defines pure mode only, and
        // `sign_prehashed` keeps the trait default ("unsupported"). Going
        // through it keeps one source of truth if pre-hashing is ever added.
        // `SigningFailed` is the only `SigningProblem` variant Kapun offers.
        self.sign_prehashed(&hash)
            .map_err(|_| kapun_crypto_provider::SigningProblem::SigningFailed)
    }
}

#[cfg(feature = "kapun-provider")]
impl Verifying for FndsaJwsVerifier {
    fn kapun_verify(
        &self,
        data: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<(), kapun_crypto_provider::VerificationProblem> {
        self.verify(&data, &signature)
            .map_err(|_| kapun_crypto_provider::VerificationProblem::SignatureInvalid)
    }

    fn kapun_verify_hash(
        &self,
        hash: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<(), kapun_crypto_provider::VerificationProblem> {
        // Always an error: `verify_prehashed` is overridden to reject
        // pre-hashed input (the draft defines pure mode only). An unverifiable
        // signature is reported as invalid, as for every other algorithm.
        self.verify_prehashed(&hash, &signature)
            .map_err(|_| kapun_crypto_provider::VerificationProblem::SignatureInvalid)
    }
}

#[cfg(feature = "kapun-provider")]
impl Metadata for FndsaJwsSigner {
    fn kapun_jose_alg(&self) -> Option<String> {
        Some(self.algorithm.name().to_string())
    }
}

#[cfg(feature = "kapun-provider")]
impl Metadata for FndsaJwsVerifier {
    fn kapun_jose_alg(&self) -> Option<String> {
        Some(self.algorithm.name().to_string())
    }
}

#[cfg(feature = "kapun-provider")]
impl Signer for FndsaJwsSigner {}

#[cfg(feature = "kapun-provider")]
impl Verifier for FndsaJwsVerifier {}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;
    use crate::jwk::KeyPair;
    use crate::jws::alg::ml_dsa::MldsaJwsAlgorithm;
    use crate::jws::JwsHeader;
    use crate::jwt::{self, JwtPayload};

    const ALGS: [FndsaAlgorithm; 2] = [FndsaAlgorithm::FnDSA512, FndsaAlgorithm::FnDSA1024];

    /// A fresh key pair for `alg` as (private JWK with `pub` + `priv`, public JWK).
    fn generate_jwks(alg: FndsaAlgorithm) -> Result<(Jwk, Jwk)> {
        let key_pair = alg.generate_key_pair()?;
        Ok((key_pair.to_jwk_key_pair(), key_pair.to_jwk_public_key()))
    }

    #[test]
    fn sign_and_verify_generated_jwk() -> Result<()> {
        let input = b"abcde12345";

        for alg in ALGS {
            let (private_jwk, public_jwk) = generate_jwks(alg)?;
            let signer = alg.signer_from_jwk(&private_jwk)?;
            let verifier = alg.verifier_from_jwk(&public_jwk)?;

            let signature = signer.sign(input)?;
            assert_eq!(signature.len(), signer.signature_len());
            verifier.verify(input, &signature)?;

            // Tampered message, tampered signature and truncated signature
            // must all fail.
            assert!(verifier.verify(b"abcde12346", &signature).is_err());
            let mut tampered = signature.clone();
            tampered[signature.len() / 2] ^= 0x01;
            assert!(verifier.verify(input, &tampered).is_err());
            assert!(verifier.verify(input, &signature[..signature.len() - 1]).is_err());

            // A signature from a different key must fail.
            let (other_private_jwk, _) = generate_jwks(alg)?;
            let other_signature = alg.signer_from_jwk(&other_private_jwk)?.sign(input)?;
            assert!(verifier.verify(input, &other_signature).is_err());
        }
        Ok(())
    }

    #[test]
    fn sign_and_verify_jwt() -> Result<()> {
        for alg in ALGS {
            let (private_jwk, public_jwk) = generate_jwks(alg)?;
            let signer = alg.signer_from_jwk(&private_jwk)?;
            let verifier = alg.verifier_from_jwk(&public_jwk)?;

            let mut payload = JwtPayload::new();
            payload.set_issuer("joe");
            let mut header = JwsHeader::new();
            header.set_token_type("JWT");

            let token = jwt::encode_with_signer(&payload, &header, &signer)?;
            let (decoded_payload, decoded_header) = jwt::decode_with_verifier(&token, &verifier)?;
            assert_eq!(decoded_header.algorithm(), Some(alg.name()));
            assert_eq!(decoded_payload.issuer(), Some("joe"));

            // A token signed with the other parameter set must be rejected
            // (its header `alg` does not match this verifier).
            let other = if alg == FndsaAlgorithm::FnDSA512 {
                FndsaAlgorithm::FnDSA1024
            } else {
                FndsaAlgorithm::FnDSA512
            };
            let (other_private_jwk, _) = generate_jwks(other)?;
            let other_token = jwt::encode_with_signer(
                &payload,
                &header,
                &other.signer_from_jwk(&other_private_jwk)?,
            )?;
            assert!(jwt::decode_with_verifier(&other_token, &verifier).is_err());
        }
        Ok(())
    }

    #[test]
    fn rejects_mismatched_algorithm() -> Result<()> {
        // FN-DSA-512 keys given to FN-DSA-1024, and vice versa.
        for (key_alg, used_as) in [
            (FndsaAlgorithm::FnDSA512, FndsaAlgorithm::FnDSA1024),
            (FndsaAlgorithm::FnDSA1024, FndsaAlgorithm::FnDSA512),
        ] {
            let (private_jwk, public_jwk) = generate_jwks(key_alg)?;
            assert!(used_as.signer_from_jwk(&private_jwk).is_err());
            assert!(used_as.verifier_from_jwk(&public_jwk).is_err());

            // Without `alg`, the key length check must still reject it.
            let mut no_alg = public_jwk.clone();
            no_alg.set_parameter("alg", None)?;
            assert!(used_as.verifier_from_jwk(&no_alg).is_err());
        }

        // An ML-DSA key is also kty "AKP"; it must not be accepted, with or
        // without its `alg`.
        let ml_dsa = MldsaJwsAlgorithm::MlDSA44.generate_key_pair()?;
        let ml_dsa_private = ml_dsa.to_jwk_key_pair();
        let ml_dsa_public = ml_dsa.to_jwk_public_key();
        for alg in ALGS {
            assert!(alg.signer_from_jwk(&ml_dsa_private).is_err());
            assert!(alg.verifier_from_jwk(&ml_dsa_public).is_err());

            let mut no_alg = ml_dsa_public.clone();
            no_alg.set_parameter("alg", None)?;
            assert!(alg.verifier_from_jwk(&no_alg).is_err());
        }
        Ok(())
    }

    #[test]
    fn rejects_wrong_use_and_key_ops() -> Result<()> {
        for alg in ALGS {
            let (private_jwk, public_jwk) = generate_jwks(alg)?;

            // `use` must be "sig" when present.
            let mut private_enc = private_jwk.clone();
            private_enc.set_key_use("enc");
            assert!(alg.signer_from_jwk(&private_enc).is_err());
            let mut public_enc = public_jwk.clone();
            public_enc.set_key_use("enc");
            assert!(alg.verifier_from_jwk(&public_enc).is_err());

            // `key_ops` must allow the operation when present.
            let mut private_verify_only = private_jwk.clone();
            private_verify_only.set_key_operations(vec!["verify"]);
            assert!(alg.signer_from_jwk(&private_verify_only).is_err());
            let mut public_sign_only = public_jwk.clone();
            public_sign_only.set_key_operations(vec!["sign"]);
            assert!(alg.verifier_from_jwk(&public_sign_only).is_err());

            // The matching values are accepted.
            let mut private_ok = private_jwk.clone();
            private_ok.set_key_use("sig");
            private_ok.set_key_operations(vec!["sign"]);
            alg.signer_from_jwk(&private_ok)?;
            let mut public_ok = public_jwk.clone();
            public_ok.set_key_use("sig");
            public_ok.set_key_operations(vec!["verify"]);
            alg.verifier_from_jwk(&public_ok)?;
        }
        Ok(())
    }

    #[test]
    fn prehashed_is_unsupported() -> Result<()> {
        let digest = [0x42u8; 32];

        for alg in ALGS {
            let (private_jwk, public_jwk) = generate_jwks(alg)?;
            let signer = alg.signer_from_jwk(&private_jwk)?;
            let verifier = alg.verifier_from_jwk(&public_jwk)?;

            assert!(matches!(
                signer.sign_prehashed(&digest),
                Err(JoseError::UnsupportedSignatureAlgorithm(_))
            ));

            // Even a valid pure-mode signature over the digest bytes must not
            // pass pre-hashed verification.
            let signature = signer.sign(&digest)?;
            verifier.verify(&digest, &signature)?;
            assert!(matches!(
                verifier.verify_prehashed(&digest, &signature),
                Err(JoseError::UnsupportedSignatureAlgorithm(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn der_and_pem_return_invalid_key_format() {
        // No FN-DSA OID / PKCS#8 / SPKI encoding is defined yet: these must
        // return an error, never panic.
        let input = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        for alg in ALGS {
            let is_invalid_key_format = |err: JoseError| matches!(err, JoseError::InvalidKeyFormat(_));
            assert!(is_invalid_key_format(alg.key_pair_from_der(input).unwrap_err()));
            assert!(is_invalid_key_format(alg.key_pair_from_pem(input).unwrap_err()));
            assert!(is_invalid_key_format(alg.signer_from_der(input).unwrap_err()));
            assert!(is_invalid_key_format(alg.signer_from_pem(input).unwrap_err()));
            assert!(is_invalid_key_format(alg.verifier_from_der(input).unwrap_err()));
            assert!(is_invalid_key_format(alg.verifier_from_pem(input).unwrap_err()));
        }
    }

    #[test]
    fn debug_does_not_leak_private_key() -> Result<()> {
        for alg in ALGS {
            let key_pair = alg.generate_key_pair()?;
            let private_bytes = match key_pair.clone().into_private_key() {
                PrivateKey::FnDsa512(bytes) | PrivateKey::FnDsa1024(bytes) => bytes,
            };
            let signer = alg.signer_from_jwk(&key_pair.to_jwk_key_pair())?;

            // A derived Debug on Vec<u8> would print "[89, 64, ...]": look for
            // the start of the key bytes in both Debug formats.
            let leaked_prefix = format!("{:?}", &private_bytes[..8]);
            let leaked_prefix = leaked_prefix.trim_end_matches(']');
            for printed in [format!("{:?}", signer), format!("{:#?}", signer)] {
                assert!(!printed.contains(leaked_prefix), "Debug leaks key bytes");
                assert!(printed.contains("PrivateKey("));
            }
        }
        Ok(())
    }
}
