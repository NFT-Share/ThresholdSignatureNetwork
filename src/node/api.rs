use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use warp::Filter;

use crate::core::*;
use crate::node::node::*;

#[derive(Debug, Clone)]
pub struct NodeAPI {
    pub node: Arc<TSNNode>,
    pub aggregator: Option<Arc<AggregatorNode>>,
}

impl NodeAPI {
    pub fn new(node: Arc<TSNNode>) -> Self {
        Self {
            node,
            aggregator: None,
        }
    }

    pub fn new_with_aggregator(node: Arc<TSNNode>, aggregator: Arc<AggregatorNode>) -> Self {
        Self {
            node,
            aggregator: Some(aggregator),
        }
    }

    /// Create warp filters for the HTTP API
    pub fn create_filters(self) -> impl Filter<Extract = impl warp::Reply, Error = warp::Rejection> + Clone {
        let api = Arc::new(self);
        
        // Health check endpoint
        let health = warp::path("health")
            .and(warp::get())
            .map(|| warp::reply::json(&HealthResponse { status: "ok".to_string() }));

        // Get public key share
        let public_key = warp::path("public-key")
            .and(warp::get())
            .and(with_api(api.clone()))
            .and_then(handle_get_public_key);

        // Get group public key
        let group_public_key = warp::path("group-public-key")
            .and(warp::get())
            .and(with_api(api.clone()))
            .and_then(handle_get_group_public_key);

        // Sign message endpoint
        let sign = warp::path("sign")
            .and(warp::post())
            .and(warp::body::json())
            .and(with_api(api.clone()))
            .and_then(handle_sign_message);

        // Verify partial signature endpoint
        let verify = warp::path("verify")
            .and(warp::post())
            .and(warp::body::json())
            .and(with_api(api.clone()))
            .and_then(handle_verify_partial);

        // Aggregate signatures endpoint (only for aggregator)
        let aggregate = warp::path("aggregate")
            .and(warp::post())
            .and(warp::body::json())
            .and(with_api(api.clone()))
            .and_then(handle_aggregate_signatures);

        health
            .or(public_key)
            .or(group_public_key)
            .or(sign)
            .or(verify)
            .or(aggregate)
    }
}

fn with_api(api: Arc<NodeAPI>) -> impl Filter<Extract = (Arc<NodeAPI>,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || api.clone())
}

#[derive(Debug, Serialize, Deserialize)]
struct HealthResponse {
    status: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SignRequest {
    message_hash: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
struct VerifyRequest {
    partial_signature: PartialSignature,
}

#[derive(Debug, Serialize, Deserialize)]
struct AggregateRequest {
    partial_signatures: Vec<PartialSignature>,
    message_hash: Vec<u8>,
}

async fn handle_get_public_key(api: Arc<NodeAPI>) -> Result<impl warp::Reply, warp::Rejection> {
    match api.node.get_public_key_share().await {
        Ok(public_key) => {
            let response = PublicKeyShare {
                node_id: api.node.config.id,
                public_key: public_key.to_encoded_point(false).as_bytes().to_vec(),
            };
            Ok(warp::reply::json(&response))
        }
        Err(e) => {
            let error_response = ErrorResponse {
                error: format!("Failed to get public key: {}", e),
            };
            Ok(warp::reply::json(&error_response))
        }
    }
}

async fn handle_get_group_public_key(api: Arc<NodeAPI>) -> Result<impl warp::Reply, warp::Rejection> {
    match api.node.get_group_public_key().await {
        Ok(public_key) => {
            let response = GroupPublicKey {
                public_key: public_key.to_encoded_point(false).as_bytes().to_vec(),
                threshold: 2, // TODO: Get from config
                total_nodes: 3, // TODO: Get from config
            };
            Ok(warp::reply::json(&response))
        }
        Err(e) => {
            let error_response = ErrorResponse {
                error: format!("Failed to get group public key: {}", e),
            };
            Ok(warp::reply::json(&error_response))
        }
    }
}

async fn handle_sign_message(
    request: SignRequest,
    api: Arc<NodeAPI>,
) -> Result<impl warp::Reply, warp::Rejection> {
    match api.node.sign_message(&request.message_hash).await {
        Ok(partial_sig) => {
            let response = SignatureResponse {
                partial_signature: Some(partial_sig),
                error: None,
            };
            Ok(warp::reply::json(&response))
        }
        Err(e) => {
            let response = SignatureResponse {
                partial_signature: None,
                error: Some(format!("Failed to sign message: {}", e)),
            };
            Ok(warp::reply::json(&response))
        }
    }
}

async fn handle_verify_partial(
    request: VerifyRequest,
    api: Arc<NodeAPI>,
) -> Result<impl warp::Reply, warp::Rejection> {
    match api.node.verify_partial_signature(&request.partial_signature).await {
        Ok(is_valid) => {
            let response = VerifyResponse { is_valid };
            Ok(warp::reply::json(&response))
        }
        Err(e) => {
            let error_response = ErrorResponse {
                error: format!("Failed to verify signature: {}", e),
            };
            Ok(warp::reply::json(&error_response))
        }
    }
}

async fn handle_aggregate_signatures(
    request: AggregateRequest,
    api: Arc<NodeAPI>,
) -> Result<impl warp::Reply, warp::Rejection> {
    let aggregator = match &api.aggregator {
        Some(agg) => agg,
        None => {
            let error_response = ErrorResponse {
                error: "This node is not an aggregator".to_string(),
            };
            return Ok(warp::reply::json(&error_response));
        }
    };

        match aggregator.aggregate_signatures(&request.partial_signatures, &request.message_hash).await {
            Ok(final_signature) => {
                let response = FinalSignatureResponse {
                    signature: final_signature.to_bytes().to_vec(),
                    message_hash: request.message_hash,
                };
                Ok(warp::reply::json(&response))
            }
        Err(e) => {
            let error_response = ErrorResponse {
                error: format!("Failed to aggregate signatures: {}", e),
            };
            Ok(warp::reply::json(&error_response))
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct VerifyResponse {
    is_valid: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct FinalSignatureResponse {
    signature: Vec<u8>,
    message_hash: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_api_creation() {
        let config = NodeConfig {
            id: 1,
            port: 8081,
            host: "localhost".to_string(),
        };

        let node = Arc::new(TSNNode::new(config, 2, 3, false));
        let api = NodeAPI::new(node);
        
        assert_eq!(api.node.config.id, 1);
        assert!(api.aggregator.is_none());
    }
}
