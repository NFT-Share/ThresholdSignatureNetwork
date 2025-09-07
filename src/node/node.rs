use anyhow::{anyhow, Result};
use k256::ecdsa::VerifyingKey;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::core::*;

#[derive(Debug, Clone)]
pub struct TSNNode {
    pub config: NodeConfig,
    pub dkg_protocol: Arc<RwLock<DKGProtocol>>,
    pub threshold_signer: Arc<RwLock<Option<ThresholdSigner>>>,
    pub is_aggregator: bool,
}

impl TSNNode {
    pub fn new(config: NodeConfig, threshold: u32, total_nodes: u32, is_aggregator: bool) -> Self {
        let dkg_protocol = Arc::new(RwLock::new(DKGProtocol::new(
            config.id,
            threshold,
            total_nodes,
        )));

        Self {
            config,
            dkg_protocol,
            threshold_signer: Arc::new(RwLock::new(None)),
            is_aggregator,
        }
    }

    /// Initialize DKG for this node
    pub async fn initialize_dkg(&self) -> Result<Vec<DKGMessage>> {
        let mut dkg = self.dkg_protocol.write().await;
        dkg.initialize()
    }

    /// Process incoming DKG messages
    pub async fn process_dkg_message(&self, message: DKGMessage) -> Result<Vec<DKGMessage>> {
        let mut dkg = self.dkg_protocol.write().await;
        dkg.process_message(message)
    }

    /// Check if DKG is completed
    pub async fn is_dkg_completed(&self) -> Result<bool> {
        let dkg = self.dkg_protocol.read().await;
        Ok(dkg.group_public_key.is_some())
    }

    /// Get the group public key
    pub async fn get_group_public_key(&self) -> Result<VerifyingKey> {
        let dkg = self.dkg_protocol.read().await;
        dkg.get_group_public_key()
    }

    /// Initialize threshold signer after DKG completion
    pub async fn initialize_threshold_signer(&self) -> Result<()> {
        let dkg = self.dkg_protocol.read().await;
        let private_share = dkg.get_private_share()?;
        let group_public_key = dkg.get_group_public_key()?;

        let threshold_signer = ThresholdSigner::new(
            self.config.id,
            private_share,
            group_public_key,
        );

        let mut signer = self.threshold_signer.write().await;
        *signer = Some(threshold_signer);

        Ok(())
    }

    /// Sign a message with threshold signature
    pub async fn sign_message(&self, message_hash: &[u8]) -> Result<PartialSignature> {
        let signer = self.threshold_signer.read().await;
        let signer = signer.as_ref()
            .ok_or_else(|| anyhow!("Threshold signer not initialized"))?;

        signer.sign_partial(message_hash)
    }

    /// Verify a partial signature
    pub async fn verify_partial_signature(&self, partial_sig: &PartialSignature) -> Result<bool> {
        let signer = self.threshold_signer.read().await;
        let signer = signer.as_ref()
            .ok_or_else(|| anyhow!("Threshold signer not initialized"))?;

        signer.verify_partial(partial_sig)
    }

    /// Get public key share for this node
    pub async fn get_public_key_share(&self) -> Result<VerifyingKey> {
        let dkg = self.dkg_protocol.read().await;
        dkg.get_public_key_share(self.config.id)
    }
}

#[derive(Debug)]
pub struct AggregatorNode {
    pub node: TSNNode,
    pub signature_aggregator: Arc<RwLock<Option<SignatureAggregator>>>,
}

impl AggregatorNode {
    pub fn new(config: NodeConfig, threshold: u32, total_nodes: u32) -> Self {
        let node = TSNNode::new(config, threshold, total_nodes, true);
        
        Self {
            node,
            signature_aggregator: Arc::new(RwLock::new(None)),
        }
    }

    /// Initialize signature aggregator after DKG completion
    pub async fn initialize_aggregator(&self) -> Result<()> {
        let group_public_key = self.node.get_group_public_key().await?;
        let aggregator = SignatureAggregator::new(group_public_key);

        let mut sig_agg = self.signature_aggregator.write().await;
        *sig_agg = Some(aggregator);

        Ok(())
    }

    /// Aggregate partial signatures into a final signature
    pub async fn aggregate_signatures(
        &self,
        partial_sigs: &[PartialSignature],
        message_hash: &[u8],
    ) -> Result<k256::ecdsa::Signature> {
        let aggregator = self.signature_aggregator.read().await;
        let aggregator = aggregator.as_ref()
            .ok_or_else(|| anyhow!("Signature aggregator not initialized"))?;

        aggregator.aggregate_signatures(partial_sigs, message_hash)
    }

    /// Verify a final signature
    pub async fn verify_final_signature(
        &self,
        signature: &k256::ecdsa::Signature,
        message_hash: &[u8],
    ) -> Result<bool> {
        let aggregator = self.signature_aggregator.read().await;
        let aggregator = aggregator.as_ref()
            .ok_or_else(|| anyhow!("Signature aggregator not initialized"))?;

        aggregator.verify_signature(signature, message_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_node_creation() {
        let config = NodeConfig {
            id: 1,
            port: 8081,
            host: "localhost".to_string(),
        };

        let node = TSNNode::new(config, 2, 3, false);
        assert_eq!(node.config.id, 1);
        assert_eq!(node.config.port, 8081);
        assert!(!node.is_aggregator);
    }

    #[tokio::test]
    async fn test_aggregator_creation() {
        let config = NodeConfig {
            id: 1,
            port: 8081,
            host: "localhost".to_string(),
        };

        let aggregator = AggregatorNode::new(config, 2, 3);
        assert_eq!(aggregator.node.config.id, 1);
        assert!(aggregator.node.is_aggregator);
    }
}
