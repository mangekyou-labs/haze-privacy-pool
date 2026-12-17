# Accepted blocks are final; scans have no reorg path

Avalanche C-Chain's Snowman consensus finalizes a block when it is accepted, and RPC `latest` returns only accepted blocks. Scans therefore read up to `latest`, treat every note they find as finalized, and have no confirmation margin or reorg rewind. Supporting a chain with probabilistic finality would mean a new log source adapter that applies a margin, not reorg handling in the Note store.
