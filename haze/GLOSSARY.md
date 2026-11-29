# Haze

Haze is a private pool that holds only USDC on Avalanche C-Chain. Users hold value as private notes. Only the holder of the matching keys can read a note or spend it.

## Notes

**Note**:
A private claim on a fixed USDC value in the pool. Onchain it appears only as its commitment.
_Avoid_: coin, UTXO, deposit (a deposit is an action that creates a note)

**Commitment**:
The public hash that represents a note in the note tree. It is the only form of the note the chain sees.

**Leaf index**:
The position of a note's commitment in the note tree. It counts only nonzero output commitments, in log order, across all private transactions in the pool.
_Avoid_: output index (that is the slot, 0 or 1, within one transaction)

**Nullifier**:
The value a spend publishes so the same note can't be spent twice. Only the note's owner can compute it.

**Spent note**:
An owned note whose nullifier has appeared as an input of a later private transaction. Spent notes do not count toward the balance.

**Owned note**:
A note whose envelope opens with the account's keys and whose plaintext matches its commitment.

**Rejected note**:
A note that is addressed to the account but cannot be trusted. Either its envelope is malformed, or it opens but the plaintext does not match the commitment. Rejected notes are reported, never silently dropped and never counted.

## Envelopes

**Envelope**:
The encrypted package that carries a note's secrets to its recipient, or audit data to an auditor. It is bound to the chain, pool, application and commitment it belongs to.
_Avoid_: ciphertext (the envelope is more than the ciphertext), memo

**Recipient plaintext**:
The note secrets inside a recipient envelope: value, blinding, note public key, encryption key hash, application, pool version and commitment.

## Discovery

**Scan**:
Reading the pool's private transaction logs to find the account's owned notes and mark which are spent.
_Avoid_: sync, recover (recovery is about one of the user's own operations), index

**Log source**:
Where a scan reads private transaction logs from, either a chain node or a fixed list.

**Checkpoint**:
The point a scan has reached, given as the next block and the next leaf index. A later scan resumes from it.

**Pool deploy block**:
The block in which the pool contract was created. A full scan starts there.

**Finalized**:
A note whose transaction is in a block that will not be reorganized away. On Avalanche C-Chain a block is finalized as soon as it is accepted.
_Avoid_: confirmed (that is an operation state)

## Wallet state

**Note store**:
The account's local record of owned notes, shared by every client. Only a scan adds notes to it, so a note appears there once the chain shows it, never earlier. That includes notes from the user's own operations.
_Avoid_: vault (ambiguous with the operation store)

**Reservation**:
A hold on an owned note while an operation that spends it is in flight, so the note is not chosen for a second spend. It ends when a scan sees the note's nullifier or the operation fails.
_Avoid_: lock, pending note

**Operation**:
An action the user started, such as a deposit, withdrawal, transfer or swap, tracked from proving to confirmation. Notes received from others are not operations.
