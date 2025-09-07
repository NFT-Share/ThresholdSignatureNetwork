use anyhow::{anyhow, Result};
use k256::{
    ecdsa::{SigningKey, VerifyingKey, Signature, signature::{Signer, Verifier}},
};
use sha2::{Digest, Sha256};

use crate::core::types::*;

#[derive(Debug)]
pub struct ThresholdSigner {
    pub node_id: u32,
    pub private_share: SigningKey,
    pub group_public_key: VerifyingKey,
}

impl ThresholdSigner {
    pub fn new(node_id: u32, private_share: SigningKey, group_public_key: VerifyingKey) -> Self {
        Self {
            node_id,
            private_share,
            group_public_key,
        }
    }

    /// Create a partial signature for a message
    pub fn sign_partial(&self, message_hash: &[u8]) -> Result<PartialSignature> {
        // Convert message hash to a 32-byte array
        let mut hash_bytes = [0u8; 32];
        if message_hash.len() == 32 {
            hash_bytes.copy_from_slice(message_hash);
        } else {
            // If not 32 bytes, hash it with SHA256
            let mut hasher = Sha256::new();
            hasher.update(message_hash);
            hash_bytes = hasher.finalize().into();
        }

        // Sign with our private share
        let signature: Signature = self.private_share.sign(&hash_bytes);

        Ok(PartialSignature {
            node_id: self.node_id,
            signature: signature.to_bytes().to_vec(),
            message_hash: message_hash.to_vec(),
        })
    }

    /// Verify a partial signature
    pub fn verify_partial(&self, partial_sig: &PartialSignature) -> Result<bool> {
        // Convert message hash to a 32-byte array
        let mut hash_bytes = [0u8; 32];
        if partial_sig.message_hash.len() == 32 {
            hash_bytes.copy_from_slice(&partial_sig.message_hash);
        } else {
            // If not 32 bytes, hash it with SHA256
            let mut hasher = Sha256::new();
            hasher.update(&partial_sig.message_hash);
            hash_bytes = hasher.finalize().into();
        }

        let signature_bytes: [u8; 64] = partial_sig.signature.clone().try_into()
            .map_err(|_| anyhow!("Invalid signature length"))?;
        let signature = Signature::from_bytes(&signature_bytes.into())
            .map_err(|e| anyhow!("Invalid signature: {}", e))?;

        // For this simple implementation, we'll verify against the group public key
        // In a real threshold signature scheme, you'd verify against the specific node's public key share
        let result = self.group_public_key.verify(&hash_bytes, &signature);
        
        Ok(result.is_ok())
    }
}

#[derive(Debug)]
pub struct SignatureAggregator {
    pub group_public_key: VerifyingKey,
}

impl SignatureAggregator {
    pub fn new(group_public_key: VerifyingKey) -> Self {
        Self {
            group_public_key,
        }
    }

    /// Aggregate partial signatures into a final signature
    /// Note: This is a simplified implementation. Real threshold signatures require
    /// more sophisticated aggregation using Lagrange interpolation
    pub fn aggregate_signatures(
        &self,
        partial_sigs: &[PartialSignature],
        message_hash: &[u8],
    ) -> Result<Signature> {
        if partial_sigs.is_empty() {
            return Err(anyhow!("No partial signatures provided"));
        }

        // For this demo, we'll use the first valid signature as the final signature
        // In a real implementation, you'd need to properly combine the shares
        let mut hash_bytes = [0u8; 32];
        if message_hash.len() == 32 {
            hash_bytes.copy_from_slice(message_hash);
        } else {
            let mut hasher = Sha256::new();
            hasher.update(message_hash);
            hash_bytes = hasher.finalize().into();
        }

        for partial_sig in partial_sigs {
            let signature_bytes: [u8; 64] = partial_sig.signature.clone().try_into()
                .map_err(|_| anyhow!("Invalid signature length"))?;
            let signature = Signature::from_bytes(&signature_bytes.into())
                .map_err(|e| anyhow!("Invalid signature: {}", e))?;

            // Verify the signature
            if self.group_public_key.verify(&hash_bytes, &signature).is_ok() {
                return Ok(signature);
            }
        }

        Err(anyhow!("No valid partial signatures found"))
    }

    /// Verify a final signature
    pub fn verify_signature(&self, signature: &Signature, message_hash: &[u8]) -> Result<bool> {
        let mut hash_bytes = [0u8; 32];
        if message_hash.len() == 32 {
            hash_bytes.copy_from_slice(message_hash);
        } else {
            let mut hasher = Sha256::new();
            hasher.update(message_hash);
            hash_bytes = hasher.finalize().into();
        }

        let result = self.group_public_key.verify(&hash_bytes, signature);
        Ok(result.is_ok())
    }
}

/// Utility functions for message hashing
pub fn hash_message(message: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(message.as_bytes());
    hasher.finalize().to_vec()
}

pub fn hash_ethereum_tx(tx_data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(tx_data);
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

    #[test]
    fn test_partial_signing() {
        let mut rng = rand::thread_rng();
        let private_key = SigningKey::random(&mut rng);
        let public_key = private_key.verifying_key();
        
        let signer = ThresholdSigner::new(1, private_key, public_key);
        let message_hash = hash_message("test message");
        
        let partial_sig = signer.sign_partial(&message_hash).unwrap();
        assert_eq!(partial_sig.node_id, 1);
        assert_eq!(partial_sig.message_hash, message_hash);
        assert_eq!(partial_sig.signature.len(), 64);
    }

    #[test]
    fn test_signature_verification() {
        let mut rng = rand::thread_rng();
        let private_key = SigningKey::random(&mut rng);
        let public_key = private_key.verifying_key();
        
        let signer = ThresholdSigner::new(1, private_key, public_key);
        let message_hash = hash_message("test message");
        
        let partial_sig = signer.sign_partial(&message_hash).unwrap();
        let is_valid = signer.verify_partial(&partial_sig).unwrap();
        
        assert!(is_valid);
    }

    #[test]
    fn test_signature_aggregation() {
        let mut rng = rand::thread_rng();
        let private_key = SigningKey::random(&mut rng);
        let public_key = private_key.verifying_key();
        
        let signer = ThresholdSigner::new(1, private_key, public_key);
        let aggregator = SignatureAggregator::new(public_key);
        let message_hash = hash_message("test message");
        
        let partial_sig = signer.sign_partial(&message_hash).unwrap();
        let final_sig = aggregator.aggregate_signatures(&[partial_sig], &message_hash).unwrap();
        
        let is_valid = aggregator.verify_signature(&final_sig, &message_hash).unwrap();
        assert!(is_valid);
    }
}
