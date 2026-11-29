import assert from "node:assert/strict";
import test from "node:test";

import { createMemoryIndexedDb } from "../sdk/typescript/src/browser-operation-vault.ts";
import { deriveEnvelopePublicKey, sealRecipientNote } from "../sdk/typescript/src/envelope.ts";
import { PRIVATE_TRANSACTION_TOPIC } from "../sdk/typescript/src/fuji-reconciliation.ts";
import { encryptionKeyHash, noteCommitment, notePublicKey, nullifier } from "../sdk/typescript/src/note.ts";
import { createNoteStore, memoryLogSource, noteStoreKeyPrefix, rpcLogSource, snapshotLogSource } from "../sdk/typescript/src/note-store.ts";
import { privateTransactionLog } from "../dev/private-transaction-log.mjs";
import { buildLiveDepositWitness, buildLiveTransferWitness } from "../dev/operator-circuit-witness.mjs";
import { buildSealedBrowserTransferWitness, buildSealedBrowserWitness } from "../sdk/typescript/src/browser-witness-flow.ts";

const POOL = "0x00beb0a5d709d0f093952fd374dbbf3d0d21d550";
const FACTS = {
  chainId: 43113,
  pool: POOL,
  poolVersion: `0x${"00".repeat(30)}b001`,
  applicationId: `0x${"00".repeat(30)}0a11`,
};
const OTHER_APP = `0x${"00".repeat(30)}0b22`;
const ACCOUNT = "0x00000000000000000000000000000000000000a1";
const ZERO = `0x${"00".repeat(32)}`;
const word = (value) => BigInt(value).toString(16).padStart(64, "0");
const field = (n) => `0x${word(n)}`;

const OUR_IKM = `0x${"11".repeat(32)}`;
const OUR_KEY = deriveEnvelopePublicKey(OUR_IKM);
const AES_KEY = new Uint8Array(32).fill(5);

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
  return { spendingSecret, blinding: field(blinding), commitment, envelope: sealed.bytes, output: { commitment, envelope: sealed.bytes } };
}

/** A PrivateTransaction log from this pool, by default for FACTS.applicationId. */
function privateTransaction({ applicationId = FACTS.applicationId, ...rest }) {
  return privateTransactionLog({ pool: POOL, applicationId, ...rest });
}

const otherDeposit = (block, commitment = field(0x51)) =>
  privateTransaction({ block, applicationId: OTHER_APP, action: 1, outputs: [{ commitment, envelope: "0x" }] });
const deposit = (block, note, logIndex = 0) => privateTransaction({ block, logIndex, action: 1, outputs: [note.output] });
const nullifierOf = (note, leafIndex) =>
  nullifier({ ...FACTS, commitment: note.commitment, leafIndex, spendingSecret: note.spendingSecret });
const spend = (block, ...nullifiers) =>
  privateTransaction({ block, action: 3, nullifiers: [nullifiers[0] ?? ZERO, nullifiers[1] ?? ZERO] });

function open({ logs = [], storage = createMemoryIndexedDb(), source = memoryLogSource(logs), key = AES_KEY, deployBlock = 0, ikm = OUR_IKM } = {}) {
  return createNoteStore({ facts: { ...FACTS, deployBlock }, account: ACCOUNT, source, storage, key, ikm });
}

test("a scan finds the note at its leaf index when another account's transaction comes first", async () => {
  const note = ourNote({ value: 250_000, secret: 7, blinding: 9 });
  const store = await open({ logs: [otherDeposit(10), privateTransaction({ block: 11, outputs: [note.output, { commitment: field(0x52) }] })] });
  await store.sync();

  assert.deepEqual(store.leaves().map((leaf) => leaf.leafIndex), [0, 1, 2]);
  assert.equal(store.balance(), 250_000n);
  const [taken] = await store.take(250_000n, "op-1");
  assert.equal(taken.leafIndex, 1);
  assert.equal(taken.spendingSecret, note.spendingSecret);
  assert.equal(taken.commitment, note.commitment);
  assert.equal(taken.nullifier, nullifierOf(note, 1));
  assert.deepEqual(store.rejected(), []);
});

test("leaf indexes count every application's outputs, skip zero commitments and follow chain order", async () => {
  const note = ourNote({ value: 1, secret: 3, blinding: 4 });
  const store = await open({
    logs: [
      privateTransaction({ block: 7, logIndex: 1, outputs: [note.output] }),
      privateTransaction({ block: 5, action: 3, outputs: [{ commitment: ZERO }, { commitment: field(0x61) }] }),
      privateTransaction({ block: 7, logIndex: 0, applicationId: OTHER_APP, outputs: [{ commitment: field(0x51) }] }),
    ],
  });
  await store.sync();
  assert.deepEqual(store.leaves().map((leaf) => leaf.commitment), [field(0x61), field(0x51), note.commitment]);
  assert.equal((await store.take(1n, "op")).at(0).leafIndex, 2);
});

test("spendable notes carry the creating action and leave out reserved and spent notes", async () => {
  const shielded = ourNote({ value: 3, secret: 31, blinding: 32 });
  const received = ourNote({ value: 4, secret: 33, blinding: 34 });
  const source = memoryLogSource([deposit(1, shielded), privateTransaction({ block: 2, action: 2, outputs: [received.output] })]);
  const store = await open({ source });
  await store.sync();
  assert.deepEqual(store.spendableNotes().map((note) => [note.leafIndex, note.action]), [[0, 1], [1, 2]]);

  await store.take(4n, "op");
  assert.deepEqual(store.spendableNotes().map((note) => note.leafIndex), [0]);
  source.append([spend(3, nullifierOf(shielded, 0))]);
  await store.sync();
  assert.deepEqual(store.spendableNotes(), []);
});

test("a later input nullifier marks the note spent", async () => {
  const note = ourNote({ value: 5, secret: 21, blinding: 22 });
  const source = memoryLogSource([deposit(1, note)]);
  const store = await open({ source });
  await store.sync();
  assert.equal(store.balance(), 5n);
  source.append([spend(2, nullifierOf(note, 0))]);
  await store.sync();
  assert.equal(store.balance(), 0n);
  await assert.rejects(() => store.take(1n, "op"), /INSUFFICIENT_BALANCE/);
});

test("envelopes for other keys, slots or pools are not ours and are not errors", async () => {
  const note = ourNote({ value: 5, secret: 31, blinding: 32 });
  const otherKey = await open({ logs: [deposit(1, note)], ikm: `0x${"22".repeat(32)}` });
  await otherKey.sync();
  assert.deepEqual([otherKey.balance(), otherKey.rejected()], [0n, []]);

  const wrongSlot = privateTransaction({ block: 1, outputs: [{ commitment: field(0x80) }, note.output] });
  const slot = await open({ logs: [wrongSlot] });
  await slot.sync();
  assert.deepEqual([slot.balance(), slot.rejected()], [0n, []]);

  const foreign = await open({ logs: [{ ...wrongSlot, address: "0x919b338f189b1e564af34a26fc002138f308f7de" }] });
  await foreign.sync();
  assert.deepEqual(foreign.leaves(), []);
});

test("rejected notes are listed by leaf index and never counted", async () => {
  const unspendable = ourNote({ value: 5, secret: 41, blinding: 42, withSecret: false });
  const store = await open({ logs: [privateTransaction({ block: 1, outputs: [unspendable.output, { commitment: field(0x90), envelope: "0x48" }] })] });
  await store.sync();
  assert.equal(store.balance(), 0n);
  assert.deepEqual(store.rejected().map(({ leafIndex, reason }) => [leafIndex, reason]), [[0, "SPENDING_SECRET_MISSING"], [1, "ENCODING_INVALID"]]);
});

test("an envelope whose plaintext does not match its commitment is rejected", async () => {
  const note = ourNote({ value: 5, secret: 43, blinding: 44 });
  const fake = field(0x99);
  const sealed = sealRecipientNote({
    ...FACTS,
    outputIndex: 0,
    commitment: fake,
    recipientPublicKey: OUR_KEY,
    ephemeralSeed: field(4300),
    note: {
      value: 5n,
      blinding: note.blinding,
      notePublicKey: notePublicKey(note.spendingSecret),
      encryptionKeyHash: encryptionKeyHash(OUR_KEY),
      applicationId: FACTS.applicationId,
      poolVersion: FACTS.poolVersion,
      commitment: fake,
      spendingSecret: note.spendingSecret,
    },
  });
  const store = await open({ logs: [privateTransaction({ block: 1, outputs: [{ commitment: fake, envelope: sealed.bytes }] })] });
  await store.sync();
  assert.equal(store.balance(), 0n);
  assert.deepEqual(store.rejected().map(({ reason }) => reason), ["COMMITMENT_MISMATCH"]);
});

test("take returns one covering note, else two, and fails when two cannot cover", async () => {
  const small = ourNote({ value: 300, secret: 71, blinding: 72 });
  const middle = ourNote({ value: 500, secret: 73, blinding: 74 });
  const large = ourNote({ value: 900, secret: 75, blinding: 76 });
  const logs = [deposit(1, small), deposit(2, middle), deposit(3, large)];

  const one = await open({ logs });
  await one.sync();
  assert.deepEqual((await one.take(400n, "op")).map((note) => note.value), [500n]);

  const two = await open({ logs });
  await two.sync();
  assert.deepEqual((await two.take(1_100n, "op")).map((note) => note.value).sort(), [300n, 900n]);

  const short = await open({ logs });
  await short.sync();
  await assert.rejects(() => short.take(1_500n, "op"), /INSUFFICIENT_BALANCE/);
  assert.deepEqual(short.reservedOperations(), []);
  assert.equal(short.balance(), 1_700n);
});

test("a second take skips notes the first one reserved", async () => {
  const a = ourNote({ value: 100, secret: 81, blinding: 82 });
  const b = ourNote({ value: 100, secret: 83, blinding: 84 });
  const store = await open({ logs: [deposit(1, a), deposit(2, b)] });
  await store.sync();
  const [first] = await store.take(100n, "op-1");
  const [second] = await store.take(100n, "op-2");
  assert.notEqual(first.leafIndex, second.leafIndex);
  assert.equal(store.balance(), 0n);
  assert.deepEqual(store.reservedOperations().sort(), ["op-1", "op-2"]);
  await assert.rejects(() => store.take(1n, "op-3"), /INSUFFICIENT_BALANCE/);
});

test("a reservation ends when a scan sees the nullifier or when the operation releases it", async () => {
  const a = ourNote({ value: 100, secret: 91, blinding: 92 });
  const b = ourNote({ value: 200, secret: 93, blinding: 94 });
  const source = memoryLogSource([deposit(1, a), deposit(2, b)]);
  const store = await open({ source });
  await store.sync();
  await store.take(100n, "spent-op");
  await store.take(200n, "failed-op");
  assert.equal(store.balance(), 0n);

  source.append([spend(3, nullifierOf(a, 0))]);
  await store.sync();
  assert.deepEqual(store.reservedOperations(), ["failed-op"]);

  await store.release("failed-op");
  assert.deepEqual(store.reservedOperations(), []);
  assert.equal(store.balance(), 200n);
});

test("a scan resumes from the checkpoint, starting at the deploy block", async () => {
  const note = ourNote({ value: 77, secret: 51, blinding: 52 });
  const chain = memoryLogSource([otherDeposit(103)]);
  const requests = [];
  const source = {
    headBlock: () => chain.headBlock(),
    logs(fromBlock, toBlock) { requests.push([fromBlock, toBlock]); return chain.logs(fromBlock, toBlock); },
  };
  const storage = createMemoryIndexedDb();
  const first = await open({ source, storage, deployBlock: 100 });
  await first.sync();
  assert.equal(first.leaves().length, 1);

  chain.append([deposit(108, note)], 109);
  const second = await open({ source, storage, deployBlock: 100 });
  await second.sync();
  assert.deepEqual(requests, [[100, 103], [104, 109]]);
  assert.equal(second.leaves().length, 2);
  assert.equal((await second.take(77n, "op")).at(0).leafIndex, 1);
});

test("a reload keeps notes and reservations, and repeating a scanned range adds nothing", async () => {
  const a = ourNote({ value: 100, secret: 101, blinding: 102 });
  const b = ourNote({ value: 100, secret: 103, blinding: 104 });
  const storage = createMemoryIndexedDb();
  const logs = [deposit(1, a), deposit(2, b)];
  const first = await open({ logs, storage });
  await first.sync();
  await first.take(100n, "op-1");

  const reloaded = await open({ logs, storage });
  assert.equal(reloaded.balance(), 100n);
  assert.deepEqual(reloaded.reservedOperations(), ["op-1"]);

  // Lose the checkpoint only: the next scan repeats blocks 0..2.
  await storage.delete(`${noteStoreKeyPrefix(FACTS, ACCOUNT)}:scan`);
  const rescanned = await open({ logs, storage });
  await rescanned.sync();
  assert.equal(rescanned.balance(), 100n);
  assert.deepEqual(rescanned.reservedOperations(), ["op-1"]);
});

test("stored notes are encrypted and a wrong key fails closed", async () => {
  const note = ourNote({ value: 1_000_000, secret: 111, blinding: 112 });
  const storage = createMemoryIndexedDb();
  const store = await open({ logs: [deposit(1, note)], storage });
  await store.sync();
  await store.take(1n, "op-1");

  const notesBlob = Buffer.from(await storage.get(`${noteStoreKeyPrefix(FACTS, ACCOUNT)}:notes`)).toString("hex");
  for (const secret of [note.spendingSecret, note.blinding, nullifierOf(note, 0)]) {
    assert.equal(notesBlob.includes(secret.slice(2)), false);
  }
  await assert.rejects(() => open({ logs: [deposit(1, note)], storage, key: new Uint8Array(32).fill(6) }), /NOTE_STORE_DECRYPTION_FAILED/);
});

test("wipe forgets every note and a rescan from the deploy block recovers them", async () => {
  const note = ourNote({ value: 42, secret: 121, blinding: 122 });
  const storage = createMemoryIndexedDb();
  const store = await open({ logs: [deposit(1, note)], storage });
  await store.sync();
  await store.take(42n, "op-1");

  await store.wipe();
  assert.deepEqual([store.balance(), store.leaves(), store.reservedOperations()], [0n, [], []]);
  assert.equal(await storage.get(`${noteStoreKeyPrefix(FACTS, ACCOUNT)}:notes`), undefined);
  await store.sync();
  assert.equal(store.balance(), 42n);
});

test("a scan recovers the deposit and transfer change the browser seals for its own account", async () => {
  const owner = { spendingSecret: field(0x5eed), x25519PublicKey: OUR_KEY };
  const facts = { ...FACTS, auditPublicKey: new Uint8Array(32).fill(9), auditKeyVersion: 1n, owner };
  const user = "0xeD37fd0d6f0f69236e7472b36796e133d20ecc32";
  const deposited = buildSealedBrowserWitness({
    ...facts,
    buildWitness: buildLiveDepositWitness,
    witnessInput: { ...FACTS, user, publicAmount: 1_000_000 },
    caseTag: new TextEncoder().encode("DEPOSIT"),
  });
  const depositOutput = { commitment: deposited.witness.note.commitment, envelope: deposited.recipientEnvelope.bytes };
  const store = await open({ logs: [deposit(3, { output: depositOutput })] });
  await store.sync();
  assert.deepEqual(store.rejected(), []);
  assert.equal(store.balance(), 1_000_000n);

  const [note] = await store.take(1_000_000n, "send");
  const sent = buildSealedBrowserTransferWitness({
    ...facts,
    buildWitness: buildLiveTransferWitness,
    witnessInput: { user },
    note: { value: Number(note.value), secret: note.spendingSecret, blinding: note.blinding, leafIndex: note.leafIndex, x25519: OUR_KEY },
    sendAmount: 400_000,
    recipientAddress: { ...FACTS, notePublicKey: notePublicKey(field(0x77)), x25519PublicKey: deriveEnvelopePublicKey(`0x${"22".repeat(32)}`) },
    caseTag: new TextEncoder().encode("SEND"),
  });
  const circom = sent.witness.circom;
  const hex = (value) => field(BigInt(value));
  const rescanned = await open({
    logs: [
      deposit(3, { output: depositOutput }),
      privateTransaction({
        block: 4,
        nullifiers: [note.nullifier, ZERO],
        outputs: [
          { commitment: hex(circom.outputCommitment0), envelope: sent.recipientEnvelope0.bytes },
          { commitment: hex(circom.outputCommitment1), envelope: sent.recipientEnvelope1.bytes },
        ],
      }),
    ],
  });
  await rescanned.sync();
  assert.deepEqual(rescanned.rejected(), []);
  assert.equal(rescanned.balance(), 600_000n);
});

test("sealing an own note fails closed when the witness owner is not the account", () => {
  const owner = { spendingSecret: field(0x5eed), x25519PublicKey: OUR_KEY };
  assert.throws(
    () => buildSealedBrowserWitness({
      ...FACTS,
      auditPublicKey: new Uint8Array(32).fill(9),
      auditKeyVersion: 1n,
      owner,
      buildWitness: (input) => buildLiveDepositWitness({ ...input, secret: field(0x99) }),
      witnessInput: { ...FACTS, user: "0xeD37fd0d6f0f69236e7472b36796e133d20ecc32", publicAmount: 1 },
      caseTag: new TextEncoder().encode("DEPOSIT"),
    }),
    /NOTE_OWNER_MISMATCH/,
  );
});

test("the RPC log source reads from the deploy block in capped ranges", async () => {
  const calls = [];
  const rpc = async (method, params) => {
    if (method === "eth_blockNumber") return "0x1388";
    calls.push([Number(params[0].fromBlock), Number(params[0].toBlock), params[0].address, params[0].topics[0]]);
    return [];
  };
  const source = rpcLogSource(rpc, POOL, 2000);
  assert.equal(await source.headBlock(), 5000);
  await source.logs(1000, 5000);
  assert.deepEqual(calls.map(([from, to]) => [from, to]), [[1000, 2999], [3000, 4999], [5000, 5000]]);
  assert.ok(calls.every(([, , address, topic]) => address === POOL && topic === PRIVATE_TRANSACTION_TOPIC));
  await assert.rejects(() => rpcLogSource(async () => null, POOL).logs(0, 1), /LOGS_UNAVAILABLE/);
});

test("the snapshot log source takes its head from the latest log and scans only new blocks", async () => {
  const note = ourNote({ value: 40, secret: 61, blinding: 62 });
  const history = [otherDeposit(103)];
  let reads = 0;
  const store = await open({ source: snapshotLogSource(async () => { reads += 1; return [...history]; }), deployBlock: 100 });
  await store.sync();
  assert.equal(store.leaves().length, 1);

  history.push(deposit(110, note));
  await store.sync();
  assert.equal(store.leaves().length, 2);
  assert.equal(store.balance(), 40n);

  await store.sync();
  assert.equal(store.leaves().length, 2);
  assert.equal(reads, 3);
});
