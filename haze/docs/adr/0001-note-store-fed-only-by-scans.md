# The Note store is fed only by scans

A note enters the Note store only when a scan finds it on chain, including the deposit and change notes from the user's own operations. Operations record the commitment they expect and nothing else. Writing notes optimistically at submit time produced guessed leaf indexes (and so wrong nullifiers) whenever another transaction landed first, and stored the same note twice once the scan rediscovered it. The cost is that a new note becomes spendable only after the next scan, which runs on confirmation anyway.

## Considered Options

- **Optimistic insert from the operation, reconciled by the scan.** Rejected. Every path then needs a merge rule keyed by commitment and a way to correct the leaf index, and the bugs came from exactly that seam.
