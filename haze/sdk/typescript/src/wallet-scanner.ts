import type { BrowserOperationStore } from "./browser-operation-vault.ts";
import { openRecipientNote, type PoolFacts } from "./envelope.ts";
import { PRIVATE_TRANSACTION_TOPIC, decodePrivateTransaction, type FujiLog, type FujiRpc } from "./fuji-reconciliation.ts";
import { noteCommitment, notePublicKey, nullifier } from "./note.ts";

type Bytes = string | Uint8Array;

/** One note-tree leaf. Indexes count every nonzero output of the pool, across all applications. */
export type TreeLeaf = { leafIndex: number; commitment: string };

/**
 * What a scan has seen so far. Everything here is public chain data, so it is safe to keep
 * unencrypted. Discovered notes are not part of it; callers keep those in the encrypted vault.
 */
export type ScanState = { nextBlock: number; leaves: TreeLeaf[]; spentNullifiers: string[] };

/** A note sealed to the scanning key that this wallet can spend. */
export type DiscoveredNote = {
  leafIndex: number;
  outputIndex: number;
  value: bigint;
  spendingSecret: string;
  blinding: string;
  notePublicKey: string;
  encryptionKeyHash: string;
  commitment: string;
  nullifier: string;
  spent: boolean;
  transactionHash?: string;
};

/** An output that opened with the scanning key but cannot be used as a note. */
export type RejectedNote = { leafIndex: number; outputIndex: number; reason: string; transactionHash?: string };

export type WalletScan = {
  state: ScanState;
  notes: DiscoveredNote[];
  rejected: RejectedNote[];
};

/** Port: where pool logs come from. Block ranges are inclusive. */
export type PoolLogSource = {
  headBlock(): Promise<number>;
  logs(fromBlock: number, toBlock: number): Promise<FujiLog[]>;
};

/** Port: where scan state is kept between syncs. */
export type ScanStateStore = {
  load(): Promise<ScanState | undefined>;
  save(state: ScanState): Promise<void>;
};

const EMPTY_STATE: ScanState = { nextBlock: 0, leaves: [], spentNullifiers: [] };
const ZERO = /^0x0*$/i;

function quantity(value: string | number | undefined): number {
  return value === undefined ? 0 : Number(BigInt(value));
}

function byChainOrder(a: FujiLog, b: FujiLog) {
  return quantity(a.blockNumber) - quantity(b.blockNumber) || quantity(a.logIndex) - quantity(b.logIndex);
}

function errorCode(error: unknown) {
  return error instanceof Error ? error.message : "ENVELOPE_INVALID";
}

function openOutput(
  facts: PoolFacts,
  ikm: Bytes,
  output: { leafIndex: number; outputIndex: number; commitment: string; envelope: string },
): Omit<DiscoveredNote, "spent" | "transactionHash"> | string | undefined {
  try {
    const note = openRecipientNote({ ...facts, outputIndex: output.outputIndex, commitment: output.commitment, ikm, envelope: output.envelope });
    if (!note) return undefined;
    if (!note.spendingSecret) return "SPENDING_SECRET_MISSING";
    if (notePublicKey(note.spendingSecret) !== note.notePublicKey.toLowerCase()) return "NOTE_KEY_MISMATCH";
    const pool = { chainId: Number(facts.chainId), pool: facts.pool, poolVersion: facts.poolVersion, applicationId: facts.applicationId };
    const commitment = noteCommitment({
      ...pool,
      value: note.value,
      ownerNotePublicKey: note.notePublicKey,
      ownerEncryptionKeyHash: note.encryptionKeyHash,
      blinding: note.blinding,
    });
    if (commitment.toLowerCase() !== output.commitment.toLowerCase()) return "COMMITMENT_MISMATCH";
    return {
      leafIndex: output.leafIndex,
      outputIndex: output.outputIndex,
      value: note.value,
      spendingSecret: note.spendingSecret,
      blinding: note.blinding,
      notePublicKey: note.notePublicKey,
      encryptionKeyHash: note.encryptionKeyHash,
      commitment,
      nullifier: nullifier({ ...pool, commitment, leafIndex: output.leafIndex, spendingSecret: note.spendingSecret }),
    };
  } catch (error) {
    return errorCode(error);
  }
}

/**
 * Walk pool logs in chain order, extending `state`. Logs must be every PrivateTransaction of
 * the pool from `state.nextBlock` on, for all applications: the note tree is shared.
 */
export function scanLogs(input: PoolFacts & { ikm?: Bytes; logs: FujiLog[]; state?: ScanState; toBlock: number }): WalletScan {
  const prior = input.state ?? EMPTY_STATE;
  const leaves = [...prior.leaves];
  const spent = new Set(prior.spentNullifiers);
  const found: Omit<DiscoveredNote, "spent">[] = [];
  const rejected: RejectedNote[] = [];
  const facts = { chainId: input.chainId, pool: input.pool, poolVersion: input.poolVersion, applicationId: input.applicationId };

  for (const log of [...input.logs].sort(byChainOrder)) {
    if (log.address.toLowerCase() !== input.pool.toLowerCase()) continue;
    const event = decodePrivateTransaction(log);
    if (!event) continue;
    for (const value of [event.inputNullifier0, event.inputNullifier1]) {
      if (!ZERO.test(value)) spent.add(value.toLowerCase());
    }
    const outputs = [
      { commitment: event.outputCommitment0, envelope: event.recipientCiphertext0 },
      { commitment: event.outputCommitment1, envelope: event.recipientCiphertext1 },
    ];
    outputs.forEach((output, outputIndex) => {
      if (ZERO.test(output.commitment)) return;
      const leafIndex = leaves.length;
      leaves.push({ leafIndex, commitment: output.commitment });
      if (!input.ikm || !output.envelope || output.envelope === "0x") return;
      const opened = openOutput(facts, input.ikm, { leafIndex, outputIndex, commitment: output.commitment, envelope: output.envelope });
      if (typeof opened === "string") rejected.push({ leafIndex, outputIndex, reason: opened, transactionHash: log.transactionHash });
      else if (opened) found.push({ ...opened, transactionHash: log.transactionHash });
    });
  }

  const state = { nextBlock: Math.max(prior.nextBlock, input.toBlock + 1), leaves, spentNullifiers: [...spent] };
  return { state, notes: found.map((note) => ({ ...note, spent: spent.has(note.nullifier.toLowerCase()) })), rejected };
}

/**
 * Wallet scanner: brings its checkpoint up to the chain head and reports notes found on the way.
 * Without `ikm` it still returns current leaves, but leaves the stored checkpoint where it was so
 * that no envelope goes unopened.
 */
export function createWalletScanner(input: PoolFacts & { source: PoolLogSource; store: ScanStateStore }) {
  return {
    async scan(ikm?: Bytes): Promise<WalletScan> {
      const state = (await input.store.load()) ?? EMPTY_STATE;
      const head = await input.source.headBlock();
      if (head < state.nextBlock) return { state, notes: [], rejected: [] };
      const logs = await input.source.logs(state.nextBlock, head);
      const scan = scanLogs({ ...input, ikm, logs, state, toBlock: head });
      if (ikm) await input.store.save(scan.state);
      return scan;
    },
  };
}

/** Adapter: PoolLogSource over JSON-RPC. Reads every PrivateTransaction of the pool. */
export function rpcLogSource(rpc: FujiRpc, pool: string): PoolLogSource {
  return {
    async headBlock() {
      return quantity(await rpc("eth_blockNumber", []) as string);
    },
    async logs(fromBlock, toBlock) {
      const logs = await rpc("eth_getLogs", [{
        address: pool,
        fromBlock: `0x${fromBlock.toString(16)}`,
        toBlock: `0x${toBlock.toString(16)}`,
        topics: [PRIVATE_TRANSACTION_TOPIC],
      }]);
      if (!Array.isArray(logs)) throw new Error("LOGS_UNAVAILABLE");
      return logs as FujiLog[];
    },
  };
}

/** Adapter: ScanStateStore over a key-value store (memory or IndexedDB, as the vault uses). */
export function keyValueScanStateStore(database: BrowserOperationStore, key: string): ScanStateStore {
  return {
    async load() {
      const bytes = await database.get(key);
      return bytes ? JSON.parse(new TextDecoder().decode(bytes)) as ScanState : undefined;
    },
    async save(state) {
      await database.put(key, new TextEncoder().encode(JSON.stringify(state)));
    },
  };
}
