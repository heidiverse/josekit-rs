use anyhow::bail;
#[cfg(feature = "kapun-provider")]
use kapun_crypto_provider::{
    oid_registry::{
        OID_PKCS1_RSASSAPSS, OID_PKCS1_SHA1WITHRSA, OID_PKCS1_SHA224WITHRSA,
        OID_PKCS1_SHA256WITHRSA, OID_PKCS1_SHA384WITHRSA, OID_PKCS1_SHA512WITHRSA,
        OID_SIG_ECDSA_WITH_SHA224, OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384,
        OID_SIG_ECDSA_WITH_SHA512,
    },
    DecodingError, KapunCryptoProvider,
};

#[cfg(all(feature = "rsa-sha1", feature = "kapun-provider"))]
use crate::jws::alg::rsassa::RsassaJwsAlgorithm::Rs1;
use crate::{
    jwk::{Jwk, KeyPair},
    jws::{JwsSigner, JwsVerifier},
};

pub mod ecdsa;
pub mod eddsa;
#[cfg(all(
    feature = "extended-algorithms",
    feature = "rustcrypto",
    not(feature = "openssl")
))]
pub mod extended;
pub mod hmac;
#[cfg(feature = "kapun-provider")]
mod kapun;
#[cfg(feature = "pqc")]
pub mod ml_dsa;
pub mod rsassa;
pub mod rsassa_pss;

impl TryFrom<&[u8]> for Box<dyn JwsVerifier> {
    type Error = anyhow::Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let der = value.as_ref();
        for alg in [crate::jws::ES256, crate::jws::ES384, crate::jws::ES512] {
            let Ok(verifier) = alg.verifier_from_der(der) else {
                continue;
            };
            return Ok(Box::new(verifier));
        }
        for alg in [
            crate::jws::RS256,
            crate::jws::RS384,
            crate::jws::RS512,
            #[cfg(feature = "rsa-sha1")]
            crate::jws::RS1,
        ] {
            let Ok(verifier) = alg.verifier_from_der(der) else {
                continue;
            };
            return Ok(Box::new(verifier));
        }
        for alg in [crate::jws::PS256, crate::jws::PS384, crate::jws::PS512] {
            let Ok(verifier) = alg.verifier_from_der(der) else {
                continue;
            };
            return Ok(Box::new(verifier));
        }
        for alg in [crate::jws::EdDSA] {
            let Ok(verifier) = alg.verifier_from_der(der) else {
                continue;
            };
            return Ok(Box::new(verifier));
        }
        #[cfg(feature = "pqc")]
        for alg in [
            crate::jws::MlDSA44,
            crate::jws::MlDSA65,
            crate::jws::MlDSA87,
        ] {
            let Ok(verifier) = alg.verifier_from_der(der) else {
                continue;
            };
            return Ok(Box::new(verifier));
        }
        bail!("invalid algorithm")
    }
}

impl TryFrom<&[u8]> for Box<dyn JwsSigner> {
    type Error = anyhow::Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let der = value.as_ref();
        for alg in [crate::jws::ES256, crate::jws::ES384, crate::jws::ES512] {
            let Ok(signer) = alg.signer_from_der(der) else {
                continue;
            };
            return Ok(Box::new(signer));
        }
        for alg in [
            crate::jws::RS256,
            crate::jws::RS384,
            crate::jws::RS512,
            #[cfg(feature = "rsa-sha1")]
            crate::jws::RS1,
        ] {
            let Ok(signer) = alg.signer_from_der(der) else {
                continue;
            };
            return Ok(Box::new(signer));
        }
        for alg in [crate::jws::PS256, crate::jws::PS384, crate::jws::PS512] {
            let Ok(signer) = alg.signer_from_der(der) else {
                continue;
            };
            return Ok(Box::new(signer));
        }
        for alg in [crate::jws::EdDSA] {
            let Ok(signer) = alg.signer_from_der(der) else {
                continue;
            };
            return Ok(Box::new(signer));
        }
        #[cfg(feature = "pqc")]
        for alg in [
            crate::jws::MlDSA44,
            crate::jws::MlDSA65,
            crate::jws::MlDSA87,
        ] {
            let Ok(signer) = alg.signer_from_der(der) else {
                continue;
            };
            return Ok(Box::new(signer));
        }
        bail!("invalid algorithm")
    }
}

impl TryFrom<&str> for Box<dyn JwsVerifier> {
    type Error = anyhow::Error;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let jwk = Jwk::from_bytes(value.as_bytes())?;
        for alg in [crate::jws::ES256, crate::jws::ES384, crate::jws::ES512] {
            let Ok(verifier) = alg.verifier_from_jwk(&jwk) else {
                continue;
            };
            return Ok(Box::new(verifier));
        }
        for alg in [
            crate::jws::RS256,
            crate::jws::RS384,
            crate::jws::RS512,
            #[cfg(feature = "rsa-sha1")]
            crate::jws::RS1,
        ] {
            let Ok(verifier) = alg.verifier_from_jwk(&jwk) else {
                continue;
            };
            return Ok(Box::new(verifier));
        }
        for alg in [crate::jws::PS256, crate::jws::PS384, crate::jws::PS512] {
            let Ok(verifier) = alg.verifier_from_jwk(&jwk) else {
                continue;
            };
            return Ok(Box::new(verifier));
        }
        for alg in [crate::jws::EdDSA] {
            let Ok(verifier) = alg.verifier_from_jwk(&jwk) else {
                continue;
            };
            return Ok(Box::new(verifier));
        }
        #[cfg(feature = "pqc")]
        for alg in [
            crate::jws::MlDSA44,
            crate::jws::MlDSA65,
            crate::jws::MlDSA87,
        ] {
            let Ok(verifier) = alg.verifier_from_jwk(&jwk) else {
                continue;
            };
            return Ok(Box::new(verifier));
        }
        bail!("invalid algorithm")
    }
}

impl TryFrom<&str> for Box<dyn JwsSigner> {
    type Error = anyhow::Error;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let jwk = Jwk::from_bytes(value.as_bytes())?;
        for alg in [crate::jws::ES256, crate::jws::ES384, crate::jws::ES512] {
            let Ok(signer) = alg.signer_from_jwk(&jwk) else {
                continue;
            };
            return Ok(Box::new(signer));
        }
        for alg in [
            crate::jws::RS256,
            crate::jws::RS384,
            crate::jws::RS512,
            #[cfg(feature = "rsa-sha1")]
            crate::jws::RS1,
        ] {
            let Ok(signer) = alg.signer_from_jwk(&jwk) else {
                continue;
            };
            return Ok(Box::new(signer));
        }
        for alg in [crate::jws::PS256, crate::jws::PS384, crate::jws::PS512] {
            let Ok(signer) = alg.signer_from_jwk(&jwk) else {
                continue;
            };
            return Ok(Box::new(signer));
        }
        for alg in [crate::jws::EdDSA] {
            let Ok(signer) = alg.signer_from_jwk(&jwk) else {
                continue;
            };
            return Ok(Box::new(signer));
        }
        #[cfg(feature = "pqc")]
        for alg in [
            crate::jws::MlDSA44,
            crate::jws::MlDSA65,
            crate::jws::MlDSA87,
        ] {
            let Ok(signer) = alg.signer_from_jwk(&jwk) else {
                continue;
            };
            return Ok(Box::new(signer));
        }
        bail!("invalid algorithm")
    }
}

impl TryFrom<&[u8]> for Box<dyn KeyPair> {
    type Error = anyhow::Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let der = value.as_ref();
        for alg in [crate::jws::ES256, crate::jws::ES384, crate::jws::ES512] {
            let Ok(key_pair) = alg.key_pair_from_der(der) else {
                continue;
            };
            return Ok(Box::new(key_pair));
        }

        for alg in [
            crate::jws::RS256,
            crate::jws::RS384,
            crate::jws::RS512,
            #[cfg(feature = "rsa-sha1")]
            crate::jws::RS1,
        ] {
            let Ok(key_pair) = alg.key_pair_from_der(der) else {
                continue;
            };
            return Ok(Box::new(key_pair));
        }
        for alg in [crate::jws::PS256, crate::jws::PS384, crate::jws::PS512] {
            let Ok(key_pair) = alg.key_pair_from_der(der) else {
                continue;
            };
            return Ok(Box::new(key_pair));
        }
        for alg in [crate::jws::EdDSA] {
            let Ok(key_pair) = alg.key_pair_from_der(der) else {
                continue;
            };
            return Ok(Box::new(key_pair));
        }
        #[cfg(feature = "pqc")]
        for alg in [
            crate::jws::MlDSA44,
            crate::jws::MlDSA65,
            crate::jws::MlDSA87,
        ] {
            let Ok(key_pair) = alg.key_pair_from_der(der) else {
                continue;
            };
            return Ok(Box::new(key_pair));
        }
        bail!("invalid algorithm")
    }
}

pub struct JosekitCryptoProvider;

#[cfg(all(
    feature = "extended-algorithms",
    feature = "rustcrypto",
    not(feature = "openssl"),
    feature = "kapun-provider"
))]
fn extended_ecdsa_verifier_for_oid<D: extended::ExtendedHash>(
    key_data: &[u8],
) -> Result<Box<dyn kapun_crypto_provider::Verifier>, DecodingError> {
    use crate::jwk::alg::ec::EcCurve;
    use crate::jws::alg::extended::EcdsaJwsAlgorithm;

    for curve in [
        EcCurve::P256,
        EcCurve::P384,
        EcCurve::P521,
        EcCurve::Secp256k1,
    ] {
        let algorithm = EcdsaJwsAlgorithm::<D>::new(curve);
        if let Ok(verifier) = algorithm.verifier_from_der(key_data) {
            return Ok(Box::new(verifier));
        }
    }
    Err(DecodingError::InvalidAlgorithm)
}

#[cfg(all(
    feature = "extended-algorithms",
    feature = "rustcrypto",
    not(feature = "openssl"),
    feature = "kapun-provider"
))]
fn extended_ecdsa_signer_for_oid<D: extended::ExtendedHash>(
    key_data: &[u8],
) -> Result<Box<dyn kapun_crypto_provider::Signer>, DecodingError> {
    use crate::jwk::alg::ec::EcCurve;
    use crate::jws::alg::extended::EcdsaJwsAlgorithm;

    for curve in [
        EcCurve::P256,
        EcCurve::P384,
        EcCurve::P521,
        EcCurve::Secp256k1,
    ] {
        let algorithm = EcdsaJwsAlgorithm::<D>::new(curve);
        if let Ok(signer) = algorithm.signer_from_der(key_data) {
            return Ok(Box::new(signer));
        }
    }
    Err(DecodingError::InvalidAlgorithm)
}

#[cfg(feature = "kapun-provider")]
impl KapunCryptoProvider for JosekitCryptoProvider {
    fn verifier(
        key_data: Vec<u8>,
    ) -> Result<Box<dyn kapun_crypto_provider::Verifier>, DecodingError> {
        if let Ok(jwk) = std::str::from_utf8(key_data.as_slice()) {
            let jws_verifier: Box<dyn JwsVerifier> = jwk
                .try_into()
                .map_err(|_| DecodingError::InvalidAlgorithm)?;
            return Ok(jws_verifier);
        }
        let jws_verifier: Box<dyn JwsVerifier> = key_data
            .as_slice()
            .try_into()
            .map_err(|_| DecodingError::InvalidAlgorithm)?;
        Ok(jws_verifier)
    }
    fn verifier_for_oid<'a>(
        key_data: Vec<u8>,
        oid: kapun_crypto_provider::oid_registry::Oid<'a>,
    ) -> Result<Box<dyn kapun_crypto_provider::Verifier + 'a>, DecodingError> {
        #[cfg(all(
            feature = "extended-algorithms",
            feature = "rustcrypto",
            not(feature = "openssl")
        ))]
        {
            use crate::jws::alg::extended::RsaJwsAlgorithm;
            use sha1::Sha1;
            use sha2::{Sha224, Sha256, Sha384, Sha512};

            if oid == OID_PKCS1_SHA1WITHRSA {
                return Ok(Box::new(
                    RsaJwsAlgorithm::<Sha1>::pkcs1v15()
                        .verifier_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            if oid == OID_PKCS1_SHA224WITHRSA {
                return Ok(Box::new(
                    RsaJwsAlgorithm::<Sha224>::pkcs1v15()
                        .verifier_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            if oid == OID_SIG_ECDSA_WITH_SHA224 {
                return extended_ecdsa_verifier_for_oid::<Sha224>(&key_data);
            }
            if oid == OID_SIG_ECDSA_WITH_SHA256 {
                return extended_ecdsa_verifier_for_oid::<Sha256>(&key_data);
            }
            if oid == OID_SIG_ECDSA_WITH_SHA384 {
                return extended_ecdsa_verifier_for_oid::<Sha384>(&key_data);
            }
            if oid == OID_SIG_ECDSA_WITH_SHA512 {
                return extended_ecdsa_verifier_for_oid::<Sha512>(&key_data);
            }
            if oid == OID_PKCS1_RSASSAPSS {
                // The Kapun provider API supplies the signature OID but not
                // RSASSA-PSS parameters such as its digest and salt length.
                return Err(DecodingError::InvalidAlgorithm);
            }
        }

        if oid == OID_PKCS1_SHA256WITHRSA {
            return Ok(Box::new(
                crate::jws::RS256
                    .verifier_from_der(key_data)
                    .map_err(|_| DecodingError::InvalidAlgorithm)?,
            ));
        }
        if oid == OID_PKCS1_SHA384WITHRSA {
            return Ok(Box::new(
                crate::jws::RS384
                    .verifier_from_der(key_data)
                    .map_err(|_| DecodingError::InvalidAlgorithm)?,
            ));
        }
        if oid == OID_PKCS1_SHA512WITHRSA {
            return Ok(Box::new(
                crate::jws::RS512
                    .verifier_from_der(key_data)
                    .map_err(|_| DecodingError::InvalidAlgorithm)?,
            ));
        }

        #[cfg(not(all(
            feature = "extended-algorithms",
            feature = "rustcrypto",
            not(feature = "openssl")
        )))]
        {
            if oid == OID_SIG_ECDSA_WITH_SHA256 {
                return Ok(Box::new(
                    crate::jws::ES256
                        .verifier_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            if oid == OID_SIG_ECDSA_WITH_SHA384 {
                return Ok(Box::new(
                    crate::jws::ES384
                        .verifier_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            if oid == OID_SIG_ECDSA_WITH_SHA512 {
                return Ok(Box::new(
                    crate::jws::ES512
                        .verifier_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            if oid == OID_PKCS1_SHA224WITHRSA || oid == OID_SIG_ECDSA_WITH_SHA224 {
                return Err(DecodingError::InvalidAlgorithm);
            }
        }

        if oid == OID_PKCS1_RSASSAPSS {
            // The Kapun provider API supplies the signature OID but not
            // RSASSA-PSS parameters such as its digest and salt length.
            return Err(DecodingError::InvalidAlgorithm);
        }

        #[cfg(not(all(
            feature = "extended-algorithms",
            feature = "rustcrypto",
            not(feature = "openssl")
        )))]
        if oid == OID_PKCS1_SHA1WITHRSA {
            #[cfg(feature = "rsa-sha1")]
            {
                return Ok(Box::new(
                    Rs1.verifier_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            #[cfg(not(feature = "rsa-sha1"))]
            Err(DecodingError::InvalidAlgorithm)
        } else {
            Self::verifier(key_data)
        }

        #[cfg(all(
            feature = "extended-algorithms",
            feature = "rustcrypto",
            not(feature = "openssl")
        ))]
        Self::verifier(key_data)
    }

    fn signer(key_data: Vec<u8>) -> Result<Box<dyn kapun_crypto_provider::Signer>, DecodingError> {
        if let Ok(jwk) = std::str::from_utf8(key_data.as_slice()) {
            let jws_signer: Box<dyn JwsSigner> = jwk
                .try_into()
                .map_err(|_| DecodingError::InvalidAlgorithm)?;
            return Ok(jws_signer);
        }
        let jws_signer: Box<dyn JwsSigner> = key_data
            .as_slice()
            .try_into()
            .map_err(|_| DecodingError::InvalidAlgorithm)?;
        Ok(jws_signer)
    }

    fn signer_for_oid<'a>(
        key_data: Vec<u8>,
        oid: kapun_crypto_provider::oid_registry::Oid<'a>,
    ) -> Result<Box<dyn kapun_crypto_provider::Signer + 'a>, DecodingError> {
        #[cfg(all(
            feature = "extended-algorithms",
            feature = "rustcrypto",
            not(feature = "openssl")
        ))]
        {
            use crate::jws::alg::extended::RsaJwsAlgorithm;
            use sha1::Sha1;
            use sha2::{Sha224, Sha256, Sha384, Sha512};

            if oid == OID_PKCS1_SHA1WITHRSA {
                return Ok(Box::new(
                    RsaJwsAlgorithm::<Sha1>::pkcs1v15()
                        .signer_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            if oid == OID_PKCS1_SHA224WITHRSA {
                return Ok(Box::new(
                    RsaJwsAlgorithm::<Sha224>::pkcs1v15()
                        .signer_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            if oid == OID_SIG_ECDSA_WITH_SHA224 {
                return extended_ecdsa_signer_for_oid::<Sha224>(&key_data);
            }
            if oid == OID_SIG_ECDSA_WITH_SHA256 {
                return extended_ecdsa_signer_for_oid::<Sha256>(&key_data);
            }
            if oid == OID_SIG_ECDSA_WITH_SHA384 {
                return extended_ecdsa_signer_for_oid::<Sha384>(&key_data);
            }
            if oid == OID_SIG_ECDSA_WITH_SHA512 {
                return extended_ecdsa_signer_for_oid::<Sha512>(&key_data);
            }
            if oid == OID_PKCS1_RSASSAPSS {
                // The Kapun provider API supplies the signature OID but not
                // RSASSA-PSS parameters such as its digest and salt length.
                return Err(DecodingError::InvalidAlgorithm);
            }
        }

        if oid == OID_PKCS1_SHA256WITHRSA {
            return Ok(Box::new(
                crate::jws::RS256
                    .signer_from_der(key_data)
                    .map_err(|_| DecodingError::InvalidAlgorithm)?,
            ));
        }
        if oid == OID_PKCS1_SHA384WITHRSA {
            return Ok(Box::new(
                crate::jws::RS384
                    .signer_from_der(key_data)
                    .map_err(|_| DecodingError::InvalidAlgorithm)?,
            ));
        }
        if oid == OID_PKCS1_SHA512WITHRSA {
            return Ok(Box::new(
                crate::jws::RS512
                    .signer_from_der(key_data)
                    .map_err(|_| DecodingError::InvalidAlgorithm)?,
            ));
        }

        #[cfg(not(all(
            feature = "extended-algorithms",
            feature = "rustcrypto",
            not(feature = "openssl")
        )))]
        {
            if oid == OID_SIG_ECDSA_WITH_SHA256 {
                return Ok(Box::new(
                    crate::jws::ES256
                        .signer_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            if oid == OID_SIG_ECDSA_WITH_SHA384 {
                return Ok(Box::new(
                    crate::jws::ES384
                        .signer_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            if oid == OID_SIG_ECDSA_WITH_SHA512 {
                return Ok(Box::new(
                    crate::jws::ES512
                        .signer_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            if oid == OID_PKCS1_SHA224WITHRSA || oid == OID_SIG_ECDSA_WITH_SHA224 {
                return Err(DecodingError::InvalidAlgorithm);
            }
        }

        if oid == OID_PKCS1_RSASSAPSS {
            // The Kapun provider API supplies the signature OID but not
            // RSASSA-PSS parameters such as its digest and salt length.
            return Err(DecodingError::InvalidAlgorithm);
        }

        if oid == OID_PKCS1_SHA1WITHRSA {
            #[cfg(feature = "rsa-sha1")]
            {
                return Ok(Box::new(
                    Rs1.signer_from_der(key_data)
                        .map_err(|_| DecodingError::InvalidAlgorithm)?,
                ));
            }
            #[cfg(not(feature = "rsa-sha1"))]
            return Err(DecodingError::InvalidAlgorithm);
        }
        Self::signer(key_data)
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        jwk::KeyPair,
        jws::{alg::ecdsa::EcdsaJwsAlgorithm::Es256, JwsSigner, JwsVerifier},
    };

    #[test]
    fn test_from() {
        let k = Es256.generate_key_pair().unwrap();
        let pk = k.to_der_public_key();
        let sk = k.into_private_key().ec_key_der().unwrap();

        let signer: Box<dyn JwsSigner> = sk.as_slice().try_into().unwrap();
        let verifier: Box<dyn JwsVerifier> = pk.as_slice().try_into().unwrap();

        let sig = signer.sign(b"test").unwrap();
        verifier.verify(b"test", &sig).unwrap();

        let kp: Box<dyn KeyPair> = sk.as_slice().try_into().unwrap();
        assert_eq!(kp.algorithm(), Some("ES256"));
        assert_eq!(kp.to_der_public_key(), pk);
    }
    #[test]
    fn test_from_str() {
        let k = Es256.generate_key_pair().unwrap();
        let pk = k.to_jwk_public_key().to_string();
        let sk = k.to_jwk_private_key().to_string();

        let signer: Box<dyn JwsSigner> = sk.as_str().try_into().unwrap();
        let verifier: Box<dyn JwsVerifier> = pk.as_str().try_into().unwrap();

        let sig = signer.sign(b"test").unwrap();
        verifier.verify(b"test", &sig).unwrap();
    }
    #[test]
    #[cfg(feature = "kapun-provider")]
    fn test_cryptoprovider() {
        use kapun_crypto_provider::KapunCryptoProvider;

        use crate::jws::alg::JosekitCryptoProvider;

        let k = Es256.generate_key_pair().unwrap();
        let pk = k.to_jwk_public_key().to_string();
        let sk = k.to_jwk_private_key().to_string();

        let Ok(signer) =
            <JosekitCryptoProvider as KapunCryptoProvider>::signer(sk.as_bytes().to_vec())
        else {
            panic!("")
        };
        let Ok(verifier) =
            <JosekitCryptoProvider as KapunCryptoProvider>::verifier(pk.as_bytes().to_vec())
        else {
            panic!("")
        };

        let sig = signer.kapun_sign(b"test".to_vec()).unwrap();
        verifier.kapun_verify(b"test".to_vec(), sig).unwrap();

        let k = Es256.generate_key_pair().unwrap();
        let pk = k.to_der_public_key();
        let sk = k.into_private_key().ec_key_der().unwrap();

        let Ok(signer) = <JosekitCryptoProvider as KapunCryptoProvider>::signer(sk) else {
            panic!("")
        };
        let Ok(verifier) = <JosekitCryptoProvider as KapunCryptoProvider>::verifier(pk) else {
            panic!("")
        };

        let sig = signer.kapun_sign(b"test".to_vec()).unwrap();
        verifier.kapun_verify(b"test".to_vec(), sig).unwrap();
    }
}
