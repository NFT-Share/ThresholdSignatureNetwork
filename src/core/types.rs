use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    pub id: u32,
    pub port: u16,
    pub host: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DKGMessage {
    pub from: u32,
    pub to: u32,
    pub round: u32,
    pub data: Vec<u8>,
    pub message_type: DKGMessageType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DKGMessageType {
    Share,
    Complaint,
    Justification,
    Success,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartialSignature {
    pub node_id: u32,
    pub signature: Vec<u8>,
    pub message_hash: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureRequest {
    pub message_hash: Vec<u8>,
    pub threshold: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureResponse {
    pub partial_signature: Option<PartialSignature>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyShare {
    pub node_id: u32,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupPublicKey {
    pub public_key: Vec<u8>,
    pub threshold: u32,
    pub total_nodes: u32,
}
