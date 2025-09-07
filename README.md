# Threshold Signer Network (TSN)

A minimal prototype where multiple nodes collectively control an EOA via threshold-secp256k1 cryptography. This allows an NFT to be fractionalized and claimed without trusting a single owner.

## Architecture

The TSN consists of:
- **Distributed Key Generation (DKG)**: Multiple nodes generate a shared secp256k1 public key
- **Threshold Signing**: Nodes collaboratively produce signatures over Ethereum transaction digests
- **Networking Layer**: WebSocket/HTTP servers for node communication

## Quick Start

```bash
# Build the project
cargo build

# Run the demo (3-5 nodes)
cargo run --bin demo

# Run individual node
cargo run --bin node -- --id 1 --port 8081
```

## Project Structure

```
src/
├── main.rs              # Demo orchestrator
├── lib.rs               # Library exports
├── core/                # Core crypto logic
│   ├── dkg.rs          # Distributed Key Generation
│   ├── threshold.rs    # Threshold signing
│   └── types.rs        # Common types
├── node/                # Node implementation
│   ├── node.rs         # Node logic
│   ├── aggregator.rs   # Signature aggregation
│   └── api.rs          # HTTP/WebSocket server
└── demo/                # Demo scripts
    ├── demo.rs         # Main demo orchestrator
    └── config.rs       # Node configuration
```

## Phase 1: DKG Implementation

Uses `threshold-secp256k1` library for secure distributed key generation.

## Phase 2: Threshold Signing

Implements partial signature collection and aggregation.

## Phase 3: Networking

Simple HTTP API for node communication.
