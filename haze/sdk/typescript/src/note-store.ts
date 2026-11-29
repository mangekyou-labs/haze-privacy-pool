import type { BrowserOperationStore } from "./browser-operation-vault.ts";
import { openRecipientNote, type PoolFacts } from "./envelope.ts";
import { PRIVATE_TRANSACTION_TOPIC, decodePrivateTransaction, type FujiLog, type FujiRpc } from "./fuji-reconciliation.ts";
import { noteCommitment, notePublicKey, nullifier } from "./note.ts";

type Bytes = string | Uint8Array;

/** One note-tree leaf. Indexes count every nonzero output of the pool, across all applications. */
export type TreeLeaf = { leafIndex: number; commitment: string };

/** The checkpoint and what the scan has seen of the pool. All public chain data, kept unencrypted. */
export type ScanState = { nextBlock: number; leaves: TreeLeaf[]; spentNullifiers: string[] };

/** A note whose envelope opens with the account's keys and whose plaintext matches its commitment. */
export type OwnedNote = {
  leafIndex: number;
  outputIndex: number;
  value: bigint;
  spendingSecret: string;
  blinding: string;
  notePublicKey: string;
  encryptionKeyHash: string;
  commitment: string;
  nullifier: string;
  transactionHash?: string;
  /** The pool action that created the note (1 shield, 2 send, 4 swap). Absent on notes stored before it was recorded. */
  action?: number;
};

/** A note addressed to the account that cannot be trusted. Reported, never counted. */
export type RejectedNote = { leafIndex: number; outputIndex: number; reason: string; transactionHash?: string };

/** Port: where a scan reads the pool's PrivateTransaction logs. Block ranges are inclusive. */
export type PoolLogSource = {
  headBlock(): Promise<number>;
  logs(fromBlock: number, toBlock: number): Promise<FujiLog[]>;
};

/** The account's local record of owned notes, fed only by scans (ADR 0001). */
export type NoteStore = {
  /** Scan from the checkpoint to the head, add owned notes, mark spent ones and end their reservations. */
  sync(): Promise<void>;
  /** Total value of owned notes that are neither spent nor reserved. */
  balance(): bigint;
  /** Owned notes that are neither spent nor reserved. */
  spendableNotes(): OwnedNote[];
  /**
   * Reserve up to two spendable notes worth at least `value` for `operationId` and return them.
   * Throws `INSUFFICIENT_BALANCE` when no such pair exists; nothing is reserved then.
   */
  take(value: bigint, operationId: string): Promise<OwnedNote[]>;
  /** End every reservation held by `operationId`, e.g. when the operation fails. */
  release(operationId: string): Promise<void>;
  /** Ids of operations that still hold a reservation. */
  reservedOperations(): string[];
  rejected(): RejectedNote[];
  /** Every note-tree leaf seen so far, in leaf order. */
  leaves(): TreeLeaf[];
  /** Delete everything stored for this account and pool. The next sync rescans from the deploy block. */
  wipe(): Promise<void>;
};

type Sealed = { notes: OwnedNote[]; rejected: RejectedNote[]; reservations: Record<string, string> };

const STORE_FORMAT = "haze-note-store-v1";
const ZERO = /^0x0*$/i;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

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
): Omit<OwnedNote, "transactionHash"> | string | undefined {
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

/** Walk logs in chain order, extending `state`. Logs must be every PrivateTransaction of the pool. */
function scanLogs(facts: PoolFacts, ikm: Bytes, logs: FujiLog[], state: ScanState, toBlock: number) {
  const leaves = [...state.leaves];
  const spent = new Set(state.spentNullifiers);
  const found: OwnedNote[] = [];
  const rejected: RejectedNote[] = [];
  for (const log of [...logs].sort(byChainOrder)) {
    if (log.address.toLowerCase() !== facts.pool.toLowerCase()) continue;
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
      if (!output.envelope || output.envelope === "0x") return;
      const opened = openOutput(facts, ikm, { leafIndex, outputIndex, commitment: output.commitment, envelope: output.envelope });
      if (typeof opened === "string") rejected.push({ leafIndex, outputIndex, reason: opened, transactionHash: log.transactionHash });
      else if (opened) found.push({ ...opened, transactionHash: log.transactionHash, action: event.action });
    });
  }
  return { state: { nextBlock: Math.max(state.nextBlock, toBlock + 1), leaves, spentNullifiers: [...spent] }, found, rejected };
}

/** Smallest single note covering `value`, else the pair with the smallest covering sum. */
function pick(notes: OwnedNote[], value: bigint): OwnedNote[] | undefined {
  const sorted = [...notes].sort((a, b) => (a.value < b.value ? -1 : a.value > b.value ? 1 : a.leafIndex - b.leafIndex));
  const single = sorted.find((note) => note.value >= value);
  if (single) return [single];
  let best: OwnedNote[] | undefined;
  for (let i = 0; i < sorted.length; i += 1) {
    for (let j = i + 1; j < sorted.length; j += 1) {
      const sum = sorted[i].value + sorted[j].value;
      if (sum >= value && (!best || sum < best[0].value + best[1].value)) best = [sorted[i], sorted[j]];
    }
  }
  return best;
}

function toJson(sealed: Sealed): string {
  return JSON.stringify({ ...sealed, notes: sealed.notes.map((note) => ({ ...note, value: note.value.toString() })) });
}

function fromJson(text: string): Sealed {
  const parsed = JSON.parse(text);
  if (!Array.isArray(parsed?.notes) || !Array.isArray(parsed?.rejected) || typeof parsed?.reservations !== "object") {
    throw new Error("invalid note store payload");
  }
  return { ...parsed, notes: parsed.notes.map((note: OwnedNote & { value: string }) => ({ ...note, value: BigInt(note.value) })) };
}

async function seal(key: CryptoKey, aad: string, sealed: Sealed): Promise<Uint8Array> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: encoder.encode(aad), tagLength: 128 },
    key,
    encoder.encode(toJson(sealed)),
  ));
  const output = new Uint8Array(1 + nonce.length + ciphertext.length);
  output[0] = 1;
  output.set(nonce, 1);
  output.set(ciphertext, 13);
  return output;
}

async function open(key: CryptoKey, aad: string, value: Uint8Array): Promise<Sealed> {
  if (value.length < 30 || value[0] !== 1) throw new Error("NOTE_STORE_DECRYPTION_FAILED");
  try {
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: value.subarray(1, 13), additionalData: encoder.encode(aad), tagLength: 128 },
      key,
      value.subarray(13),
    );
    return fromJson(decoder.decode(plaintext));
  } catch {
    throw new Error("NOTE_STORE_DECRYPTION_FAILED");
  }
}

/** Storage key prefix for one account in one pool. Versioned so a format change starts clean. */
export function noteStoreKeyPrefix(facts: PoolFacts, account: string): string {
  return `${STORE_FORMAT}:${Number(facts.chainId)}:${facts.applicationId.toLowerCase()}:${facts.pool.toLowerCase()}:${account.toLowerCase()}`;
}

/**
 * Open the Note store for `account`. `key` is a 32-byte AES key the caller derives (for example
 * with `deriveBrowserVaultKey`); a wrong key fails with `NOTE_STORE_DECRYPTION_FAILED`.
 * `ikm` opens envelopes sealed to the account.
 */
export async function createNoteStore(input: {
  facts: PoolFacts & { deployBlock: number };
  account: string;
  source: PoolLogSource;
  storage: BrowserOperationStore;
  key: Uint8Array;
  ikm: Bytes;
}): Promise<NoteStore> {
  const { facts, source, storage, ikm } = input;
  const prefix = noteStoreKeyPrefix(facts, input.account);
  const scanKey = `${prefix}:scan`;
  const notesKey = `${prefix}:notes`;
  const aesKey = await crypto.subtle.importKey("raw", input.key, "AES-GCM", false, ["encrypt", "decrypt"]);
  const empty = (): ScanState => ({ nextBlock: facts.deployBlock, leaves: [], spentNullifiers: [] });

  const storedNotes = await storage.get(notesKey);
  let sealed: Sealed = storedNotes ? await open(aesKey, notesKey, storedNotes) : { notes: [], rejected: [], reservations: {} };
  const storedScan = storedNotes ? await storage.get(scanKey) : undefined;
  let state: ScanState = storedScan ? JSON.parse(decoder.decode(storedScan)) : empty();
  let spent = new Set(state.spentNullifiers);
  let syncing: Promise<void> | undefined;

  const unspent = () => sealed.notes.filter((note) => !spent.has(note.nullifier.toLowerCase()));
  const spendable = () => unspent().filter((note) => !(note.nullifier.toLowerCase() in sealed.reservations));

  async function persistNotes() {
    await storage.put(notesKey, await seal(aesKey, notesKey, sealed));
  }

  async function scan() {
    const head = await source.headBlock();
    if (head < state.nextBlock) return;
    const logs = await source.logs(state.nextBlock, head);
    const result = scanLogs(facts, ikm, logs, state, head);
    const nextSpent = new Set(result.state.spentNullifiers);
    const known = new Set(sealed.notes.map((note) => note.leafIndex));
    const knownRejected = new Set(sealed.rejected.map((note) => note.leafIndex));
    const reservations = Object.fromEntries(Object.entries(sealed.reservations).filter(([id]) => !nextSpent.has(id)));
    sealed = {
      notes: [...sealed.notes, ...result.found.filter((note) => !known.has(note.leafIndex))],
      rejected: [...sealed.rejected, ...result.rejected.filter((note) => !knownRejected.has(note.leafIndex))],
      reservations,
    };
    // Notes first: if the checkpoint write is lost, the next scan repeats the range and the
    // leaf-index check above drops what was already stored.
    await persistNotes();
    await storage.put(scanKey, encoder.encode(JSON.stringify(result.state)));
    state = result.state;
    spent = nextSpent;
  }

  return {
    async sync() {
      syncing ??= scan().finally(() => { syncing = undefined; });
      return syncing;
    },
    balance() {
      return spendable().reduce((sum, note) => sum + note.value, 0n);
    },
    spendableNotes() {
      return structuredClone(spendable());
    },
    async take(value, operationId) {
      const chosen = pick(spendable(), value);
      if (!chosen) throw new Error("INSUFFICIENT_BALANCE");
      for (const note of chosen) sealed.reservations[note.nullifier.toLowerCase()] = operationId;
      await persistNotes();
      return structuredClone(chosen);
    },
    async release(operationId) {
      const before = Object.keys(sealed.reservations).length;
      sealed.reservations = Object.fromEntries(Object.entries(sealed.reservations).filter(([, id]) => id !== operationId));
      if (Object.keys(sealed.reservations).length !== before) await persistNotes();
    },
    reservedOperations() {
      return [...new Set(Object.values(sealed.reservations))];
    },
    rejected() {
      return structuredClone(sealed.rejected);
    },
    leaves() {
      return structuredClone(state.leaves);
    },
    async wipe() {
      await storage.delete(notesKey);
      await storage.delete(scanKey);
      sealed = { notes: [], rejected: [], reservations: {} };
      state = empty();
      spent = new Set();
    },
  };
}

/**
 * Adapter: PoolLogSource over JSON-RPC. `eth_getLogs` is split into ranges of at most
 * `maxRange` blocks, since public nodes cap the range.
 */
export function rpcLogSource(rpc: FujiRpc, pool: string, maxRange = 2048): PoolLogSource {
  return {
    async headBlock() {
      return quantity(await rpc("eth_blockNumber", []) as string);
    },
    async logs(fromBlock, toBlock) {
      const all: FujiLog[] = [];
      for (let start = fromBlock; start <= toBlock; start += maxRange) {
        const end = Math.min(toBlock, start + maxRange - 1);
        const logs = await rpc("eth_getLogs", [{
          address: pool,
          fromBlock: `0x${start.toString(16)}`,
          toBlock: `0x${end.toString(16)}`,
          topics: [PRIVATE_TRANSACTION_TOPIC],
        }]);
        if (!Array.isArray(logs)) throw new Error("LOGS_UNAVAILABLE");
        all.push(...(logs as FujiLog[]));
      }
      return all;
    },
  };
}

/**
 * Adapter: PoolLogSource over a reader that returns the pool's whole log history at once, such
 * as a server route that caches it. `headBlock` loads the history and reports its latest block;
 * `logs` filters that copy. A sync with no new logs scans nothing.
 */
export function snapshotLogSource(readAll: () => Promise<FujiLog[]>): PoolLogSource {
  let snapshot: FujiLog[] = [];
  return {
    async headBlock() {
      snapshot = await readAll();
      return Math.max(0, ...snapshot.map((log) => quantity(log.blockNumber)));
    },
    async logs(fromBlock, toBlock) {
      return snapshot.filter((log) => quantity(log.blockNumber) >= fromBlock && quantity(log.blockNumber) <= toBlock);
    },
  };
}

/** Adapter: PoolLogSource over a fixed, growable list of logs. The head is the latest block added. */
export function memoryLogSource(initial: FujiLog[] = []) {
  const logs = [...initial];
  let head = Math.max(0, ...logs.map((log) => quantity(log.blockNumber)));
  return {
    async headBlock() {
      return head;
    },
    async logs(fromBlock: number, toBlock: number) {
      return logs.filter((log) => quantity(log.blockNumber) >= fromBlock && quantity(log.blockNumber) <= toBlock);
    },
    /** Add logs, moving the head to `headBlock` or to the latest log's block. */
    append(added: FujiLog[], headBlock?: number) {
      logs.push(...added);
      head = Math.max(head, headBlock ?? 0, ...added.map((log) => quantity(log.blockNumber)));
    },
  };
}
