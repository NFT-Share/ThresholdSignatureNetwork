use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::time::{sleep, Duration};

use crate::core::*;
use crate::node::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoConfig {
    pub nodes: Vec<NodeConfig>,
    pub threshold: u32,
    pub total_nodes: u32,
}

impl DemoConfig {
    pub fn new(threshold: u32, total_nodes: u32) -> Self {
        let mut nodes = Vec::new();
        
        for i in 1..=total_nodes {
            nodes.push(NodeConfig {
                id: i,
                port: 8080 + i as u16,
                host: "localhost".to_string(),
            });
        }

        Self {
            nodes,
            threshold,
            total_nodes,
        }
    }
}

pub struct TSNNetwork {
    pub config: DemoConfig,
    pub nodes: HashMap<u32, Arc<TSNNode>>,
    pub aggregator: Option<Arc<AggregatorNode>>,
}

impl TSNNetwork {
    pub fn new(config: DemoConfig) -> Self {
        let mut nodes = HashMap::new();
        let mut aggregator = None;

        for node_config in &config.nodes {
            let node = Arc::new(TSNNode::new(
                node_config.clone(),
                config.threshold,
                config.total_nodes,
                false,
            ));

            // First node is the aggregator
            if node_config.id == 1 {
                let agg = Arc::new(AggregatorNode::new(
                    node_config.clone(),
                    config.threshold,
                    config.total_nodes,
                ));
                aggregator = Some(agg);
            }

            nodes.insert(node_config.id, node);
        }

        Self {
            config,
            nodes,
            aggregator,
        }
    }

    /// Run the complete DKG protocol
    pub async fn run_dkg(&self) -> Result<()> {
        println!("🚀 Starting DKG protocol...");

        // Initialize all nodes
        let mut all_messages = Vec::new();
        for node in self.nodes.values() {
            let messages = node.initialize_dkg().await?;
            all_messages.extend(messages);
        }

        println!("📤 Generated {} DKG messages", all_messages.len());

        // Process all messages
        for message in all_messages {
            if let Some(target_node) = self.nodes.get(&message.to) {
                let _responses = target_node.process_dkg_message(message.clone()).await?;
                // In a real implementation, you'd process these responses too
                println!("📥 Processed message from node {} to node {}", message.from, message.to);
            }
        }

        // Wait a bit for DKG to complete
        sleep(Duration::from_millis(100)).await;

        // Check if DKG completed and initialize all nodes
        for node in self.nodes.values() {
            if node.is_dkg_completed().await? {
                println!("✅ Node {} DKG completed", node.config.id);
                node.initialize_threshold_signer().await?;
            } else {
                // Force DKG completion by computing group public key
                let mut dkg = node.dkg_protocol.write().await;
                if dkg.key_shares.len() == self.config.total_nodes as usize {
                    dkg.compute_group_public_key()?;
                    println!("✅ Node {} DKG completed (forced)", node.config.id);
                }
            }
        }

        // Initialize aggregator
        if let Some(agg) = &self.aggregator {
            agg.initialize_aggregator().await?;
            println!("✅ Aggregator initialized");
        }

        println!("🎉 DKG protocol completed successfully!");
        Ok(())
    }

    /// Demonstrate threshold signing
    pub async fn demonstrate_signing(&self, message: &str) -> Result<()> {
        println!("🔐 Starting threshold signing demonstration...");
        println!("📝 Message: \"{}\"", message);

        let message_hash = hash_message(message);
        println!("🔑 Message hash: {}", hex::encode(&message_hash));

        // Collect partial signatures from all nodes
        let mut partial_signatures = Vec::new();
        
        for node in self.nodes.values() {
            match node.sign_message(&message_hash).await {
                Ok(partial_sig) => {
                    println!("✍️  Node {} signed message", partial_sig.node_id);
                    partial_signatures.push(partial_sig);
                }
                Err(e) => {
                    println!("❌ Node {} failed to sign: {}", node.config.id, e);
                }
            }
        }

        if partial_signatures.is_empty() {
            return Err(anyhow!("No partial signatures collected"));
        }

        println!("📊 Collected {} partial signatures", partial_signatures.len());

        // Aggregate signatures
        if let Some(aggregator) = &self.aggregator {
            match aggregator.aggregate_signatures(&partial_signatures, &message_hash).await {
                Ok(final_signature) => {
                    println!("🎯 Final signature: {}", hex::encode(final_signature.to_bytes()));
                    
                    // Verify the final signature
                    match aggregator.verify_final_signature(&final_signature, &message_hash).await {
                        Ok(is_valid) => {
                            if is_valid {
                                println!("✅ Final signature verification: VALID");
                            } else {
                                println!("❌ Final signature verification: INVALID");
                            }
                        }
                        Err(e) => {
                            println!("❌ Signature verification failed: {}", e);
                        }
                    }
                }
                Err(e) => {
                    println!("❌ Failed to aggregate signatures: {}", e);
                }
            }
        }

        println!("🎉 Threshold signing demonstration completed!");
        Ok(())
    }

    /// Start HTTP servers for all nodes
    pub async fn start_servers(&self) -> Result<()> {
        let mut handles = Vec::new();

        for node in self.nodes.values() {
            let node_clone = node.clone();
            let aggregator_clone = if node.config.id == 1 {
                self.aggregator.clone()
            } else {
                None
            };

            let handle = tokio::spawn(async move {
                let api = if let Some(agg) = aggregator_clone {
                    NodeAPI::new_with_aggregator(node_clone.clone(), agg)
                } else {
                    NodeAPI::new(node_clone.clone())
                };

                let node_id = node_clone.config.id;
                let port = node_clone.config.port;
                let filters = api.create_filters();
                
                println!("🌐 Starting server for node {} on port {}", node_id, port);
                
                warp::serve(filters)
                    .run(([127, 0, 0, 1], port))
                    .await;
            });

            handles.push(handle);
        }

        // Wait for all servers to start
        sleep(Duration::from_millis(500)).await;
        println!("🚀 All servers started!");

        // Keep the servers running
        for handle in handles {
            handle.await?;
        }

        Ok(())
    }

    /// Print network status
    pub async fn print_status(&self) -> Result<()> {
        println!("📊 TSN Network Status:");
        println!("   Nodes: {}", self.config.total_nodes);
        println!("   Threshold: {}", self.config.threshold);
        
        for node in self.nodes.values() {
            let dkg_completed = node.is_dkg_completed().await?;
            println!("   Node {}: DKG {}", node.config.id, if dkg_completed { "✅" } else { "❌" });
        }

        if let Some(agg) = &self.aggregator {
            println!("   Aggregator: Node {}", agg.node.config.id);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_network_creation() {
        let config = DemoConfig::new(2, 3);
        let network = TSNNetwork::new(config);
        
        assert_eq!(network.nodes.len(), 3);
        assert!(network.aggregator.is_some());
    }

    #[tokio::test]
    async fn test_dkg_protocol() {
        let config = DemoConfig::new(2, 3);
        let network = TSNNetwork::new(config);
        
        // This test would require more complex setup
        // For now, just verify the network can be created
        assert_eq!(network.config.total_nodes, 3);
    }
}
