use anyhow::Result;
use std::env;

use tsn::demo::*;

#[tokio::main]
async fn main() -> Result<()> {
    println!("🌟 Threshold Signer Network (TSN) Demo");
    println!("=====================================");

    // Parse command line arguments
    let args: Vec<String> = env::args().collect();
    let threshold = if args.len() > 1 {
        args[1].parse::<u32>().unwrap_or(2)
    } else {
        2
    };
    
    let total_nodes = if args.len() > 2 {
        args[2].parse::<u32>().unwrap_or(3)
    } else {
        3
    };

    println!("📋 Configuration:");
    println!("   Threshold: {}", threshold);
    println!("   Total Nodes: {}", total_nodes);
    println!();

    // Create network configuration
    let config = DemoConfig::new(threshold, total_nodes);
    let network = TSNNetwork::new(config);

    // Print initial status
    network.print_status().await?;
    println!();

    // Phase 1: Run DKG
    println!("🔄 Phase 1: Distributed Key Generation");
    network.run_dkg().await?;
    println!();

    // Print status after DKG
    network.print_status().await?;
    println!();

    // Phase 2: Demonstrate threshold signing
    println!("🔄 Phase 2: Threshold Signing");
    let test_message = "Hello, Threshold Signer Network!";
    network.demonstrate_signing(test_message).await?;
    println!();

    // Phase 3: Start HTTP servers
    println!("🔄 Phase 3: Starting HTTP Servers");
    println!("🌐 Servers will be available at:");
    for node_config in &network.config.nodes {
        println!("   Node {}: http://localhost:{}", node_config.id, node_config.port);
    }
    println!();
    println!("📡 Available endpoints:");
    println!("   GET  /health - Health check");
    println!("   GET  /public-key - Get node's public key share");
    println!("   GET  /group-public-key - Get group public key");
    println!("   POST /sign - Sign a message");
    println!("   POST /verify - Verify a partial signature");
    println!("   POST /aggregate - Aggregate signatures (aggregator only)");
    println!();

    // Start servers (this will block)
    println!("🚀 Starting servers... (Press Ctrl+C to stop)");
    network.start_servers().await?;

    Ok(())
}
