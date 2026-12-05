use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{AeadInPlace, generic_array::GenericArray},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const HYBRID_LABEL: &[u8] = b"LVLT-HYBRID-MLKEM768-P256-v1";
pub const SIGNATURE_LABEL: &[u8] = b"LVLT-SIG-v1";

pub struct HybridMaterial<'a> {
    pub mlkem_shared_secret: &'a [u8],
    pub p256_shared_secret: &'a [u8],
    pub mlkem_ciphertext: &'a [u8],
    pub p256_ciphertext: &'a [u8],
    pub mlkem_public_key: &'a [u8],
    pub p256_public_key: &'a [u8],
}

pub fn combine_hybrid_secrets(material: &HybridMaterial<'_>) -> Zeroizing<[u8; 32]> {
    let mut hash = Sha3_256::new();
    hash.update(material.mlkem_shared_secret);
    hash.update(material.p256_shared_secret);
    hash.update(material.mlkem_ciphertext);
    hash.update(material.p256_ciphertext);
    hash.update(material.mlkem_public_key);
    hash.update(material.p256_public_key);
    hash.update(HYBRID_LABEL);
    Zeroizing::new(hash.finalize().into())
}

pub fn wrap_dek_hybrid(
    dek: &[u8; 32],
    material: &HybridMaterial<'_>,
    stanza_aad: &[u8],
) -> Result<Vec<u8>> {
    let kek = combine_hybrid_secrets(material);
    encrypt(dek, stanza_aad, &kek, &[0; 12])
}

pub fn unwrap_dek_hybrid(
    wrapped_dek: &[u8],
    material: &HybridMaterial<'_>,
    stanza_aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let kek = combine_hybrid_secrets(material);
    let plaintext = decrypt(wrapped_dek, stanza_aad, &kek, &[0; 12])?;
    let dek: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidStanza)?;
    Ok(Zeroizing::new(dek))
}

pub fn encrypt(plaintext: &[u8], aad: &[u8], key: &[u8; 32], nonce: &[u8; 12]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(key));
    let mut buffer = Zeroizing::new(plaintext.to_vec());
    cipher
        .encrypt_in_place(Nonce::from_slice(nonce), aad, &mut *buffer)
        .map_err(|_| Error::EncryptionFailed)?;
    Ok(std::mem::take(&mut *buffer))
}

pub fn decrypt(
    ciphertext: &[u8],
    aad: &[u8],
    key: &[u8; 32],
    nonce: &[u8; 12],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(key));
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_in_place(Nonce::from_slice(nonce), aad, &mut *buffer)
        .map_err(|_| Error::DecryptionFailed)?;
    Ok(buffer)
}

pub fn sign(header: &[u8], ciphertext: &[u8], signing_key: &SigningKey) -> [u8; 64] {
    signing_key
        .sign(&signature_digest(header, ciphertext))
        .to_bytes()
}

pub fn verify(
    header: &[u8],
    ciphertext: &[u8],
    signature: &[u8; 64],
    verifying_key: &VerifyingKey,
) -> Result<()> {
    verifying_key
        .verify_strict(
            &signature_digest(header, ciphertext),
            &Signature::from_bytes(signature),
        )
        .map_err(|_| Error::InvalidSignature)
}

pub fn signature_digest(header: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(SIGNATURE_LABEL);
    hash.update(header);
    hash.update(ciphertext);
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_wrap_round_trip_and_binding() {
        let material = HybridMaterial {
            mlkem_shared_secret: &[1; 32],
            p256_shared_secret: &[2; 32],
            mlkem_ciphertext: &[3; 32],
            p256_ciphertext: &[4; 33],
            mlkem_public_key: &[5; 32],
            p256_public_key: &[6; 33],
        };
        let dek = [9; 32];
        let wrapped = wrap_dek_hybrid(&dek, &material, b"stanza").unwrap();
        assert_eq!(
            *unwrap_dek_hybrid(&wrapped, &material, b"stanza").unwrap(),
            dek
        );
        assert!(unwrap_dek_hybrid(&wrapped, &material, b"other").is_err());
    }

    #[test]
    fn strict_verification_rejects_small_order_keys_and_signatures() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let verifying_key = VerifyingKey::from_bytes(&identity).unwrap();
        let mut signature = [0u8; 64];
        signature[0] = 1;
        assert!(verify(b"header", b"ciphertext", &signature, &verifying_key,).is_err());
    }

    #[test]
    fn signature_binds_header_and_ciphertext() {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let signature = sign(b"header", b"ciphertext", &signing_key);
        verify(
            b"header",
            b"ciphertext",
            &signature,
            &signing_key.verifying_key(),
        )
        .unwrap();
        assert!(
            verify(
                b"other",
                b"ciphertext",
                &signature,
                &signing_key.verifying_key()
            )
            .is_err()
        );
        assert!(
            verify(
                b"header",
                b"other",
                &signature,
                &signing_key.verifying_key()
            )
            .is_err()
        );
    }
}
