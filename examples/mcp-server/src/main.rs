// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io;

use protoarc_mcp_server_example::McpServer;

fn main() -> io::Result<()> {
    let mut server = McpServer::new_in_memory();
    let stdin = io::stdin();
    let stdout = io::stdout();
    server.serve(stdin.lock(), stdout.lock())
}
