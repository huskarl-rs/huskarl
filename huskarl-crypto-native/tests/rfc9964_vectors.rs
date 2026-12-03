//! Known-answer tests against RFC 9964 Appendix A.1 (JOSE), RFC 9881
//! Appendix C (PKCS#8), and OpenSSL-generated ML-DSA keys.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use huskarl_core::{
    crypto::{
        signer::{AsymmetricJwsSignerSelector as _, JwsSigner as _},
        verifier::{JwsVerifier as _, KeyMatch},
    },
    jwk::{AsymmetricPrivateJwk, Jwk},
};
use huskarl_crypto_native::asymmetric::{
    signer::{AsymmetricAlgorithm, PrivateKey, pkcs8_der, pkcs8_pem},
    verifier::AsymmetricPublicKey,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Rfc9964Vector {
    jwk: Jwk,
    jws: String,
}

#[tokio::test]
async fn rfc9964_appendix_a1_jose_vectors() {
    let vectors: Vec<Rfc9964Vector> =
        serde_json::from_str(include_str!("vectors/rfc9964_a1.json")).unwrap();
    assert_eq!(vectors.len(), 3);

    for vector in vectors {
        let alg = vector.jwk.algorithm().unwrap().to_owned();
        let expected_kid = vector.jwk.kid.as_deref().unwrap().to_owned();

        // 1. RFC 9964 §6: the vector's `kid` is the RFC 7638 / RFC 9964 AKP thumbprint.
        let public_jwk = vector.jwk.public_jwk().unwrap();
        assert_eq!(
            public_jwk.thumbprint(),
            expected_kid,
            "thumbprint mismatch for {alg}"
        );

        // 2. Import the private JWK (validates 32-byte `priv` seed and checks
        //    that the derived public key matches the RFC's `pub` bytes).
        let private_jwk: AsymmetricPrivateJwk =
            vector.jwk.private_jwk().unwrap().try_into().unwrap();
        let private_key = PrivateKey::from_jwk(private_jwk).unwrap();

        // 3. Parse the RFC 9964 compact JWS and verify its signature with our verifier.
        let parts: Vec<&str> = vector.jws.split('.').collect();
        assert_eq!(parts.len(), 3, "expected compact JWS for {alg}");
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let rfc_signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();

        let verifier = AsymmetricPublicKey::from_jwk(public_jwk).unwrap();
        let key_match = KeyMatch::builder().alg(&alg).kid(&expected_kid).build();
        verifier
            .verify(signing_input.as_bytes(), &rfc_signature, &key_match)
            .await
            .unwrap_or_else(|e| panic!("RFC 9964 {alg} JWS failed verification: {e:?}"));

        // 4. Sign the same input with our signer and verify with the same verifier.
        let signer = private_key.select_asymmetric_signer().await;
        let our_signature = signer.sign(signing_input.as_bytes()).await.unwrap();
        verifier
            .verify(signing_input.as_bytes(), &our_signature, &key_match)
            .await
            .unwrap_or_else(|e| panic!("huskarl {alg} signature failed verification: {e:?}"));
    }
}

#[tokio::test]
async fn openssl_pkcs8_ml_dsa_both_and_expanded_only() {
    // Generated with `openssl genpkey -algorithm ML-DSA-65` (RFC 9881 `both` choice).
    let both_pem = include_str!("vectors/openssl_mldsa65_both.pem");
    let jwk = pkcs8_pem(both_pem, AsymmetricAlgorithm::MlDsa65, Some("openssl-pq")).unwrap();
    assert_eq!(jwk.algorithm(), Some("ML-DSA-65"));

    let key = PrivateKey::from_jwk(jwk).unwrap();
    let signer = key.select_asymmetric_signer().await;
    let sig = signer.sign(b"openssl interop").await.unwrap();
    let verifier = AsymmetricPublicKey::from_jwk(signer.public_key_jwk().into_owned()).unwrap();
    verifier
        .verify(
            b"openssl interop",
            &sig,
            &KeyMatch::builder()
                .alg("ML-DSA-65")
                .kid("openssl-pq")
                .build(),
        )
        .await
        .unwrap();

    // Tampering with the expandedKey portion of a `both` key must be rejected (RFC 9881 §6).
    let mut der = pkcs8::SecretDocument::from_pem(both_pem)
        .unwrap()
        .1
        .as_bytes()
        .to_vec();
    let last = der.len() - 1;
    der[last] ^= 0xFF;
    let err = pkcs8_der(&der, AsymmetricAlgorithm::MlDsa65, None).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("expandedKey does not match"),
        "unexpected error: {msg}"
    );

    // Generated with `-provparam ml-dsa.output_formats=priv-only` (RFC 9881 `expandedKey`-only):
    // rejected with a clear message explaining that the 32-byte seed is required.
    let expanded_only_pem = include_str!("vectors/openssl_mldsa65_expanded_only.pem");
    let err = pkcs8_pem(expanded_only_pem, AsymmetricAlgorithm::MlDsa65, None).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("32-byte seed"), "unexpected error: {msg}");
}

#[derive(Deserialize)]
struct Rfc9881Vectors {
    ml_dsa_44_seed: String,
    ml_dsa_44_expanded: String,
    ml_dsa_44_both: String,
    ml_dsa_65_seed: String,
    ml_dsa_65_both: String,
    ml_dsa_87_seed: String,
    ml_dsa_87_both: String,
    c4_inconsistent_both: String,
}

#[test]
fn rfc9881_appendix_c_pkcs8_vectors() {
    let v: Rfc9881Vectors = serde_json::from_str(include_str!("vectors/rfc9881_c.json")).unwrap();

    // RFC 9881 Appendix C.1: `seed` and `both` representations of the same key
    // must decode to the exact same JWK for all three parameter sets.
    for (alg, seed_pem, both_pem) in [
        (
            AsymmetricAlgorithm::MlDsa44,
            &v.ml_dsa_44_seed,
            &v.ml_dsa_44_both,
        ),
        (
            AsymmetricAlgorithm::MlDsa65,
            &v.ml_dsa_65_seed,
            &v.ml_dsa_65_both,
        ),
        (
            AsymmetricAlgorithm::MlDsa87,
            &v.ml_dsa_87_seed,
            &v.ml_dsa_87_both,
        ),
    ] {
        let from_seed = pkcs8_pem(seed_pem, alg, Some("rfc9881")).unwrap();
        let from_both = pkcs8_pem(both_pem, alg, Some("rfc9881")).unwrap();
        assert_eq!(from_seed, from_both, "seed vs both mismatch for {alg:?}");
        PrivateKey::from_jwk(from_both).unwrap();
    }

    // RFC 9881 Appendix C.1.1.2: `expandedKey`-only is rejected with a clear seed error.
    let err = pkcs8_pem(&v.ml_dsa_44_expanded, AsymmetricAlgorithm::MlDsa44, None).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("32-byte seed"), "unexpected error: {msg}");

    // RFC 9881 Appendix C.4 Example 1: inconsistent `seed` and `expandedKey` in
    // the `both` choice MUST be rejected with a clear mismatch error.
    let err = pkcs8_pem(&v.c4_inconsistent_both, AsymmetricAlgorithm::MlDsa44, None).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("expandedKey does not match"),
        "unexpected error: {msg}"
    );
}
