import assert from "node:assert/strict";
import test from "node:test";

import { createMemoryIndexedDb } from "../sdk/typescript/src/browser-operation-vault.ts";
import { deriveEnvelopePublicKey, sealRecipientNote } from "../sdk/typescript/src/envelope.ts";
import { PRIVATE_TRANSACTION_TOPIC } from "../sdk/typescript/src/fuji-reconciliation.ts";
import { encryptionKeyHash, noteCommitment, notePublicKey, nullifier } from "../sdk/typescript/src/note.ts";
import { createWalletScanner, keyValueScanStateStore, scanLogs } from "../sdk/typescript/src/wallet-scanner.ts";

const POOL = "0x00beb0a5d709d0f093952fd374dbbf3d0d21d550";
const FACTS = {
  chainId: 43113,
  pool: POOL,
  poolVersion: `0x${"00".repeat(30)}b001`,
  applicationId: `0x${"00".repeat(30)}0a11`,
};
const OTHER_APP = `0x${"00".repeat(30)}0b22`;
const ZERO = `0x${"00".repeat(32)}`;
const word = (value) => BigInt(value).toString(16).padStart(64, "0");
const field = (n) => `0x${word(n)}`;

const OUR_IKM = `0x${"11".repeat(32)}`;
const OUR_KEY = deriveEnvelopePublicKey(OUR_IKM);

/** A note owned by OUR_KEY, sealed for one output slot. */
function ourNote({ value, secret, blinding, outputIndex = 0, withSecret = true }) {
  const spendingSecret = field(secret);
  const npk = notePublicKey(spendingSecret);
  const enc = encryptionKeyHash(OUR_KEY);
  const commitment = noteCommitment({ ...FACTS, value, ownerNotePublicKey: npk, ownerEncryptionKeyHash: enc, blinding: field(blinding) });
  const sealed = sealRecipientNote({
    ...FACTS,
    outputIndex,
    commitment,
    recipientPublicKey: OUR_KEY,
    ephemeralSeed: field(secret + 1000),
    note: {
      value: BigInt(value),
      blinding: field(blinding),
      notePublicKey: npk,
      encryptionKeyHash: enc,
      applicationId: FACTS.applicationId,
      poolVersion: FACTS.poolVersion,
      commitment,
      ...(withSecret ? { spendingSecret } : {}),
    },
  });
  return { spendingSecret, commitment, envelope: sealed.bytes };
}

function bytesArg(hex) {
  const raw = (hex ?? "0x").replace(/^0x/, "");
  return word(raw.length / 2) + raw.padEnd(Math.ceil(raw.length / 64) * 64, "0");
}

/** ABI-encode a PrivateTransaction log the way HazePool emits it. */
function privateTransaction({ block, logIndex = 0, applicationId = FACTS.applicationId, action = 2, nullifiers = [ZERO, ZERO], outputs = [] }) {
  const [out0 = {}, out1 = {}] = outputs;
  const head = [1, 1, 7, nullifiers[0], nullifiers[1], out0.commitment ?? ZERO, out1.commitment ?? ZERO, 0, 0, 0, 0, 0, 0].map(word);
  const tails = [out0.envelope, out1.envelope, "0x"].map(bytesArg);
  let offset = 16 * 32;
  const offsets = tails.map((tail) => { const at = offset; offset += tail.length / 2; return word(at); });
  return {
    address: POOL,
    topics: [PRIVATE_TRANSACTION_TOPIC, applicationId, field(action), field(0xabc)],
    data: `0x${[...head, ...offsets, ...tails].join("")}`,
    blockNumber: `0x${block.toString(16)}`,
    logIndex: `0x${logIndex.toString(16)}`,
    transactionHash: field(block * 100 + logIndex),
  };
}

const otherDeposit = (block) => privateTransaction({ block, applicationId: OTHER_APP, action: 1, outputs: [{ commitment: field(0x51), envelope: "0x" }] });

test("seal, then scan, then find the note at its leaf index", () => {
  const note = ourNote({ value: 250_000, secret: 7, blinding: 9 });
  const logs = [otherDeposit(10), privateTransaction({ block: 11, outputs: [{ commitment: note.commitment, envelope: note.envelope }, { commitment: field(0x52) }] })];

  const scan = scanLogs({ ...FACTS, ikm: OUR_IKM, logs, toBlock: 11 });

  assert.deepEqual(scan.state.leaves.map((leaf) => leaf.leafIndex), [0, 1, 2]);
  assert.equal(scan.state.nextBlock, 12);
  assert.equal(scan.notes.length, 1);
  const [found] = scan.notes;
  assert.equal(found.leafIndex, 1);
  assert.equal(found.value, 250_000n);
  assert.equal(found.spendingSecret, note.spendingSecret);
  assert.equal(found.commitment, note.commitment);
  assert.equal(found.nullifier, nullifier({ ...FACTS, commitment: note.commitment, leafIndex: 1, spendingSecret: note.spendingSecret }));
  assert.equal(found.spent, false);
  assert.deepEqual(scan.rejected, []);
});

test("leaf indexes count every application's outputs and skip zero commitments", () => {
  const note = ourNote({ value: 1, secret: 3, blinding: 4 });
  const logs = [
    privateTransaction({ block: 5, action: 3, outputs: [{ commitment: ZERO }, { commitment: field(0x61) }] }),
    otherDeposit(6),
    privateTransaction({ block: 7, outputs: [{ commitment: note.commitment, envelope: note.envelope }] }),
  ];
  const scan = scanLogs({ ...FACTS, ikm: OUR_IKM, logs, toBlock: 7 });
  assert.deepEqual(scan.state.leaves.map((leaf) => leaf.commitment), [field(0x61), field(0x51), note.commitment]);
  assert.equal(scan.notes[0].leafIndex, 2);
});

test("logs are walked in chain order whatever order the source returns", () => {
  const note = ourNote({ value: 1, secret: 3, blinding: 4 });
  const logs = [privateTransaction({ block: 9, logIndex: 1, outputs: [{ commitment: note.commitment, envelope: note.envelope }] }), privateTransaction({ block: 9, logIndex: 0, outputs: [{ commitment: field(0x70) }] })];
  const scan = scanLogs({ ...FACTS, ikm: OUR_IKM, logs, toBlock: 9 });
  assert.equal(scan.notes[0].leafIndex, 1);
});

test("a later input nullifier marks the found note spent", () => {
  const note = ourNote({ value: 5, secret: 21, blinding: 22 });
  const spentBy = nullifier({ ...FACTS, commitment: note.commitment, leafIndex: 0, spendingSecret: note.spendingSecret });
  const logs = [
    privateTransaction({ block: 1, outputs: [{ commitment: note.commitment, envelope: note.envelope }] }),
    privateTransaction({ block: 2, action: 3, nullifiers: [spentBy, ZERO] }),
  ];
  const scan = scanLogs({ ...FACTS, ikm: OUR_IKM, logs, toBlock: 2 });
  assert.equal(scan.notes[0].spent, true);
  assert.deepEqual(scan.state.spentNullifiers, [spentBy]);
});

test("envelopes for other keys, slots or pools are not ours and are not errors", () => {
  const note = ourNote({ value: 5, secret: 31, blinding: 32 });
  const wrongSlot = privateTransaction({ block: 1, outputs: [{ commitment: field(0x80) }, { commitment: note.commitment, envelope: note.envelope }] });
  const scan = scanLogs({ ...FACTS, ikm: `0x${"22".repeat(32)}`, logs: [privateTransaction({ block: 0, outputs: [{ commitment: note.commitment, envelope: note.envelope }] })], toBlock: 0 });
  assert.deepEqual([scan.notes, scan.rejected], [[], []]);
  const slot = scanLogs({ ...FACTS, ikm: OUR_IKM, logs: [wrongSlot], toBlock: 1 });
  assert.deepEqual([slot.notes, slot.rejected], [[], []]);
  const foreign = scanLogs({ ...FACTS, ikm: OUR_IKM, logs: [{ ...wrongSlot, address: "0x919b338f189b1e564af34a26fc002138f308f7de" }], toBlock: 1 });
  assert.deepEqual(foreign.state.leaves, []);
});

test("notes that open but cannot be spent are reported, not hidden", () => {
  const unspendable = ourNote({ value: 5, secret: 41, blinding: 42, withSecret: false });
  const scan = scanLogs({ ...FACTS, ikm: OUR_IKM, logs: [privateTransaction({ block: 1, outputs: [{ commitment: unspendable.commitment, envelope: unspendable.envelope }, { commitment: field(0x90), envelope: "0x48" }] })], toBlock: 1 });
  assert.deepEqual(scan.notes, []);
  assert.deepEqual(scan.rejected.map(({ leafIndex, reason }) => [leafIndex, reason]), [[0, "SPENDING_SECRET_MISSING"], [1, "ENCODING_INVALID"]]);
});

test("the scanner resumes from its stored cursor and keeps counting leaves", async () => {
  const note = ourNote({ value: 77, secret: 51, blinding: 52 });
  const chain = [otherDeposit(3), privateTransaction({ block: 8, outputs: [{ commitment: note.commitment, envelope: note.envelope }] })];
  const requests = [];
  let head = 5;
  const source = {
    async headBlock() { return head; },
    async logs(fromBlock, toBlock) {
      requests.push([fromBlock, toBlock]);
      return chain.filter((log) => Number(log.blockNumber) >= fromBlock && Number(log.blockNumber) <= toBlock);
    },
  };
  const store = keyValueScanStateStore(createMemoryIndexedDb(), "scan:test");
  const scanner = createWalletScanner({ ...FACTS, source, store });

  const first = await scanner.scan(OUR_IKM);
  assert.deepEqual([first.state.leaves.length, first.notes.length], [1, 0]);
  head = 9;
  const second = await createWalletScanner({ ...FACTS, source, store }).scan(OUR_IKM);
  assert.deepEqual(requests, [[0, 5], [6, 9]]);
  assert.equal(second.notes[0].leafIndex, 1);
  assert.equal(second.state.leaves.length, 2);
  assert.deepEqual(await store.load(), second.state);
});

test("a scan without the scan key returns leaves but keeps the cursor, so no note is skipped", async () => {
  const note = ourNote({ value: 9, secret: 61, blinding: 62 });
  const chain = [privateTransaction({ block: 2, outputs: [{ commitment: note.commitment, envelope: note.envelope }] })];
  const source = { async headBlock() { return 4; }, async logs() { return chain; } };
  const store = keyValueScanStateStore(createMemoryIndexedDb(), "scan:test");
  const scanner = createWalletScanner({ ...FACTS, source, store });

  const leavesOnly = await scanner.scan();
  assert.deepEqual([leavesOnly.state.leaves.length, leavesOnly.notes.length], [1, 0]);
  assert.equal(await store.load(), undefined);
  assert.equal((await scanner.scan(OUR_IKM)).notes[0].leafIndex, 0);
});
