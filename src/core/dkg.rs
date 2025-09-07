use anyhow::{anyhow, Result};
use k256::{
    ecdsa::{SigningKey, VerifyingKey},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::core::types::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyShare {
    pub node_id: u32,
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
}

impl KeyShare {
    pub fn new(node_id: u32, private_key: SigningKey) -> Self {
        let public_key = private_key.verifying_key();
        Self {
            node_id,
            private_key: private_key.to_bytes().to_vec(),
            public_key: public_key.to_encoded_point(false).as_bytes().to_vec(),
        }
    }

    pub fn get_signing_key(&self) -> Result<SigningKey> {
        let bytes: [u8; 32] = self.private_key.clone().try_into()
            .map_err(|_| anyhow!("Invalid private key length"))?;
        SigningKey::from_bytes(&bytes.into())
            .map_err(|e| anyhow!("Failed to create signing key: {}", e))
    }

    pub fn get_verifying_key(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_sec1_bytes(&self.public_key)
            .map_err(|e| anyhow!("Failed to create verifying key: {}", e))
    }
}

#[derive(Debug)]
pub struct DKGProtocol {
    pub node_id: u32,
    pub threshold: u32,
    pub total_nodes: u32,
    pub key_shares: HashMap<u32, KeyShare>,
    pub group_public_key: Option<VerifyingKey>,
}

impl DKGProtocol {
    pub fn new(node_id: u32, threshold: u32, total_nodes: u32) -> Self {
        Self {
            node_id,
            threshold,
            total_nodes,
            key_shares: HashMap::new(),
            group_public_key: None,
        }
    }

    /// Initialize DKG by generating a key share for this node
    pub fn initialize(&mut self) -> Result<Vec<DKGMessage>> {
        // Generate a random signing key for this node
        let mut rng = rand::thread_rng();
        let private_key = SigningKey::random(&mut rng);
        let key_share = KeyShare::new(self.node_id, private_key);
        
        self.key_shares.insert(self.node_id, key_share.clone());

        // Create messages to broadcast our public key to all other nodes
        let mut messages = Vec::new();
        
        for i in 1..=self.total_nodes {
            if i != self.node_id {
                let message = DKGMessage {
                    from: self.node_id,
                    to: i,
                    round: 1,
                    data: bincode::serialize(&key_share.public_key)?,
                    message_type: DKGMessageType::Share,
                };
                messages.push(message);
            }
        }

        Ok(messages)
    }

    /// Process incoming DKG messages
    pub fn process_message(&mut self, message: DKGMessage) -> Result<Vec<DKGMessage>> {
        match message.message_type {
            DKGMessageType::Share => {
                let public_key_bytes: Vec<u8> = bincode::deserialize(&message.data)?;
                let _public_key = VerifyingKey::from_sec1_bytes(&public_key_bytes)
                    .map_err(|e| anyhow!("Invalid public key: {}", e))?;

                // Create a key share entry for this node
                let key_share = KeyShare {
                    node_id: message.from,
                    private_key: Vec::new(), // We don't have the private key
                    public_key: public_key_bytes,
                };
                
                self.key_shares.insert(message.from, key_share);
                
                // If we have all public keys, we can compute the group public key
                if self.key_shares.len() == self.total_nodes as usize {
                    self.compute_group_public_key()?;
                    
                    // Broadcast success message
                    let success_message = DKGMessage {
                        from: self.node_id,
                        to: 0, // Broadcast to all
                        round: 2,
                        data: Vec::new(),
                        message_type: DKGMessageType::Success,
                    };
                    return Ok(vec![success_message]);
                }
            }
            DKGMessageType::Success => {
                // DKG completed successfully
                if self.group_public_key.is_none() {
                    self.compute_group_public_key()?;
                }
            }
            _ => {
                // For this simple implementation, we'll skip complaints and justifications
            }
        }
        
        Ok(Vec::new())
    }

    /// Compute the group public key from all public keys
    /// For simplicity, we'll use the first node's public key as the group key
    /// In a real implementation, you'd need to properly aggregate the keys
    fn compute_group_public_key(&mut self) -> Result<()> {
        if self.key_shares.len() != self.total_nodes as usize {
            return Err(anyhow!("Not enough public keys to compute group public key"));
        }

        // For simplicity, use our own public key as the group key
        let our_share = self.key_shares.get(&self.node_id)
            .ok_or_else(|| anyhow!("No key share for our node"))?;
        
        self.group_public_key = Some(our_share.get_verifying_key()?);
        
        Ok(())
    }

    /// Get our private key share
    pub fn get_private_share(&self) -> Result<SigningKey> {
        let share = self.key_shares.get(&self.node_id)
            .ok_or_else(|| anyhow!("No private share available"))?;

        share.get_signing_key()
    }

    /// Get the group public key
    pub fn get_group_public_key(&self) -> Result<VerifyingKey> {
        self.group_public_key
            .ok_or_else(|| anyhow!("Group public key not computed yet"))
    }

    /// Get public key share for a specific node
    pub fn get_public_key_share(&self, node_id: u32) -> Result<VerifyingKey> {
        let share = self.key_shares.get(&node_id)
            .ok_or_else(|| anyhow!("Public key not found for node {}", node_id))?;

        share.get_verifying_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dkg_initialization() {
        let mut dkg = DKGProtocol::new(1, 2, 3);
        let messages = dkg.initialize().unwrap();
        
        assert_eq!(messages.len(), 2); // Messages to nodes 2 and 3
        assert!(dkg.key_shares.contains_key(&1));
    }

    #[test]
    fn test_key_share_creation() {
        let mut rng = rand::thread_rng();
        let private_key = SigningKey::random(&mut rng);
        let key_share = KeyShare::new(1, private_key);
        
        assert_eq!(key_share.node_id, 1);
        assert!(!key_share.private_key.is_empty());
        assert!(!key_share.public_key.is_empty());
    }
}
