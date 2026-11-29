import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { chacha20 } from "@noble/ciphers/chacha";

import {
  decodeEnvelope,
  deriveEnvelopePublicKey,
  encodeEnvelope,
  envelopeHash,
  openAuditRecord,
  openRecipientNote,
  sealAuditRecord,
  sealRecipientNote,
} from "../sdk/typescript/src/envelope.ts";

const HAZE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const vectors = JSON.parse(readFileSync(resolve(HAZE_ROOT, "circuits/vectors/v1/haze-protocol-v1.json"), "utf8"));
const positive = (name) => vectors.positive.find((vector) => vector.name === name);
const negative = (name) => vectors.negative.find((vector) => vector.name === name);

const RECIPIENT = positive("recipient_hpke_seal_open");
const AUDIT = positive("audit_hpke_seal_open");

/**
 * The vector `sender_seed` seeds Rust's ChaCha20Rng, and the hpke crate draws the
 * ephemeral IKM as the first 32 bytes of that keystream.
 */
function ephemeralIkm(senderSeed) {
  return chacha20(Buffer.from(senderSeed.slice(2), "hex"), new Uint8Array(12), new Uint8Array(32));
}

/** Cut a 0x hex string into named fields of the given byte lengths. */
function fields(hex, layout) {
  const out = {};
  let offset = 2;
  for (const [name, length] of layout) {
    out[name] = `0x${hex.slice(offset, offset + length * 2)}`;
    offset += length * 2;
  }
  assert.equal(offset, hex.length, "layout covers the whole value");
  return out;
}

const POOL_LAYOUT = [
  ["chainId", 8],
  ["pool", 20],
  ["poolVersion", 32],
  ["applicationId", 32],
];

function recipientFacts() {
  const f = fields(RECIPIENT.aad, [...POOL_LAYOUT, ["outputIndex", 1], ["commitment", 32], ["envelopeVersion", 1]]);
  assert.equal(f.envelopeVersion, "0x01");
  return {
    chainId: BigInt(f.chainId),
    pool: f.pool,
    poolVersion: f.poolVersion,
    applicationId: f.applicationId,
    outputIndex: Number(f.outputIndex),
    commitment: f.commitment,
  };
}

function recipientNote() {
  const f = fields(RECIPIENT.plaintext, [
    ["value", 8],
    ["blinding", 32],
    ["notePublicKey", 32],
    ["encryptionKeyHash", 32],
    ["applicationId", 32],
    ["poolVersion", 32],
    ["commitment", 32],
  ]);
  return { ...f, value: BigInt(f.value) };
}

function auditFacts() {
  const f = fields(AUDIT.aad, [
    ...POOL_LAYOUT,
    ["keyVersion", 8],
    ["auditDataCommitment", 32],
    ["action", 1],
    ["actionReference", 32],
  ]);
  return {
    chainId: BigInt(f.chainId),
    pool: f.pool,
    poolVersion: f.poolVersion,
    applicationId: f.applicationId,
    keyVersion: BigInt(f.keyVersion),
    auditDataCommitment: f.auditDataCommitment,
    action: Number(f.action),
    actionReference: f.actionReference,
  };
}

function flipLastByte(hex) {
  const last = Number.parseInt(hex.slice(-2), 16) ^ 0x01;
  return `${hex.slice(0, -2)}${last.toString(16).padStart(2, "0")}`;
}

test("the envelope public key matches the vector", () => {
  assert.equal(deriveEnvelopePublicKey(RECIPIENT.recipient_ikm), RECIPIENT.recipient_public_key);
  assert.equal(deriveEnvelopePublicKey(AUDIT.recipient_ikm), AUDIT.recipient_public_key);
});

test("sealing a recipient note reproduces the vector bytes", () => {
  const facts = recipientFacts();
  assert.equal(facts.chainId, 43113n);
  const sealed = sealRecipientNote({
    ...facts,
    recipientPublicKey: RECIPIENT.recipient_public_key,
    ephemeralSeed: ephemeralIkm(RECIPIENT.sender_seed),
    note: recipientNote(),
  });
  const envelope = decodeEnvelope(sealed.bytes);
  assert.equal(envelope.purpose, "recipient");
  assert.equal(envelope.keyVersion, 0n);
  assert.equal(envelope.encapsulatedKey, RECIPIENT.encapsulated_key);
  assert.equal(envelope.ciphertext, RECIPIENT.ciphertext);
  assert.equal(sealed.hash, envelopeHash(sealed.bytes));
});

test("opening the vector recipient envelope returns the note", () => {
  const envelope = {
    purpose: "recipient",
    keyVersion: 0n,
    encapsulatedKey: RECIPIENT.encapsulated_key,
    ciphertext: RECIPIENT.ciphertext,
  };
  const note = openRecipientNote({ ...recipientFacts(), ikm: RECIPIENT.recipient_ikm, envelope });
  assert.deepEqual(note, recipientNote());
  assert.equal(note.value, 1_000_000n);
  // The encoded bytes open the same way.
  const fromBytes = openRecipientNote({
    ...recipientFacts(),
    ikm: RECIPIENT.recipient_ikm,
    envelope: encodeEnvelope(envelope),
  });
  assert.deepEqual(fromBytes, note);
});

test("a transfer note carries the off-vector spending secret and opens again", () => {
  const facts = recipientFacts();
  const note = { ...recipientNote(), spendingSecret: `0x${"5a".repeat(32)}` };
  const sealed = sealRecipientNote({
    ...facts,
    recipientPublicKey: RECIPIENT.recipient_public_key,
    ephemeralSeed: ephemeralIkm(RECIPIENT.sender_seed),
    note,
  });
  const envelope = decodeEnvelope(sealed.bytes);
  // 232-byte plaintext plus the 16-byte tag.
  assert.equal((envelope.ciphertext.length - 2) / 2, 232 + 16);
  assert.notEqual(envelope.ciphertext, RECIPIENT.ciphertext);
  const opened = openRecipientNote({ ...facts, ikm: RECIPIENT.recipient_ikm, envelope: sealed.bytes });
  assert.deepEqual(opened, note);
});

test("a recipient envelope opened against any other fact returns null", () => {
  assert.equal(negative("hpke_open_wrong_aad").reason, "CIPHERTEXT_INVALID");
  const envelope = {
    purpose: "recipient",
    keyVersion: 0n,
    encapsulatedKey: RECIPIENT.encapsulated_key,
    ciphertext: RECIPIENT.ciphertext,
  };
  const facts = recipientFacts();
  const wrong = [
    { chainId: facts.chainId + 1n },
    { pool: flipLastByte(facts.pool) },
    { poolVersion: flipLastByte(facts.poolVersion) },
    { applicationId: flipLastByte(facts.applicationId) },
    { outputIndex: facts.outputIndex + 1 },
    { commitment: flipLastByte(facts.commitment) },
  ];
  for (const change of wrong) {
    assert.equal(openRecipientNote({ ...facts, ...change, ikm: RECIPIENT.recipient_ikm, envelope }), null);
  }
  assert.equal(openRecipientNote({ ...facts, ikm: AUDIT.recipient_ikm, envelope }), null);
  assert.equal(
    openRecipientNote({ ...facts, ikm: RECIPIENT.recipient_ikm, envelope: { ...envelope, ciphertext: flipLastByte(envelope.ciphertext) } }),
    null,
  );
});

test("sealing refuses a note that disagrees with its facts", () => {
  const base = {
    ...recipientFacts(),
    recipientPublicKey: RECIPIENT.recipient_public_key,
    ephemeralSeed: ephemeralIkm(RECIPIENT.sender_seed),
  };
  const note = recipientNote();
  const cases = [
    ["applicationId", "APPLICATION_MISMATCH"],
    ["poolVersion", "POOL_VERSION_MISMATCH"],
    ["commitment", "COMMITMENT_MISMATCH"],
  ];
  for (const [field, code] of cases) {
    assert.throws(
      () => sealRecipientNote({ ...base, note: { ...note, [field]: flipLastByte(note[field]) } }),
      (error) => error.code === code,
    );
  }
});

test("sealing an audit record reproduces the vector bytes and opens again", () => {
  const facts = auditFacts();
  assert.equal(facts.keyVersion, 1n);
  const sealed = sealAuditRecord({
    ...facts,
    recipientPublicKey: AUDIT.recipient_public_key,
    ephemeralSeed: ephemeralIkm(AUDIT.sender_seed),
    plaintext: AUDIT.plaintext,
  });
  const envelope = decodeEnvelope(sealed.bytes);
  assert.equal(envelope.purpose, "audit");
  assert.equal(envelope.keyVersion, 1n);
  assert.equal(envelope.encapsulatedKey, AUDIT.encapsulated_key);
  assert.equal(envelope.ciphertext, AUDIT.ciphertext);

  const opened = openAuditRecord({ ...facts, ikm: AUDIT.recipient_ikm, envelope: sealed.bytes });
  assert.equal(`0x${Buffer.from(opened).toString("hex")}`, AUDIT.plaintext);
});

test("an audit envelope opened against any other fact returns null", () => {
  const facts = auditFacts();
  const envelope = {
    purpose: "audit",
    keyVersion: facts.keyVersion,
    encapsulatedKey: AUDIT.encapsulated_key,
    ciphertext: AUDIT.ciphertext,
  };
  const wrong = [
    { chainId: facts.chainId + 1n },
    { pool: flipLastByte(facts.pool) },
    { auditDataCommitment: flipLastByte(facts.auditDataCommitment) },
    { action: facts.action + 1 },
    { actionReference: flipLastByte(facts.actionReference) },
  ];
  for (const change of wrong) {
    assert.equal(openAuditRecord({ ...facts, ...change, ikm: AUDIT.recipient_ikm, envelope }), null);
  }
  assert.throws(
    () => openAuditRecord({ ...facts, keyVersion: 2n, ikm: AUDIT.recipient_ikm, envelope }),
    (error) => error.code === "ENCODING_INVALID",
  );
});

test("an envelope of the wrong purpose is refused", () => {
  const audit = { purpose: "audit", keyVersion: 1n, encapsulatedKey: AUDIT.encapsulated_key, ciphertext: AUDIT.ciphertext };
  assert.throws(
    () => openRecipientNote({ ...recipientFacts(), ikm: RECIPIENT.recipient_ikm, envelope: audit }),
    (error) => error.code === "ENCODING_INVALID",
  );
});

test("envelope hashes match the vectors", () => {
  const recipient = {
    purpose: "recipient",
    keyVersion: 0n,
    encapsulatedKey: `0x${"11".repeat(32)}`,
    ciphertext: `0x${"22".repeat(48)}`,
  };
  const audit = {
    purpose: "audit",
    keyVersion: 1n,
    encapsulatedKey: `0x${"33".repeat(32)}`,
    ciphertext: `0x${"44".repeat(64)}`,
  };
  assert.equal(envelopeHash(recipient), positive("recipient_envelope_hash").hash);
  assert.equal(envelopeHash(audit), positive("audit_envelope_hash").hash);
  assert.equal(envelopeHash(encodeEnvelope(audit)), positive("audit_envelope_hash").hash);
  assert.deepEqual(decodeEnvelope(encodeEnvelope(audit)), audit);
});

test("malformed envelopes are refused with the right code", () => {
  assert.equal(negative("oversized_envelope_encap").reason, "ENCODING_INVALID");
  const good = encodeEnvelope({
    purpose: "recipient",
    keyVersion: 0n,
    encapsulatedKey: `0x${"11".repeat(32)}`,
    ciphertext: `0x${"22".repeat(48)}`,
  });
  const mutate = (index, value) => {
    const bytes = new Uint8Array(good);
    bytes[index] = value;
    return bytes;
  };
  const code = (code) => (error) => error.code === code;

  assert.throws(() => decodeEnvelope(mutate(4, 2)), code("VERSION_UNSUPPORTED"));
  assert.throws(() => decodeEnvelope(mutate(0, 0)), code("ENCODING_INVALID")); // magic
  assert.throws(() => decodeEnvelope(mutate(5, 3)), code("ENCODING_INVALID")); // purpose
  assert.throws(() => decodeEnvelope(mutate(11, 4)), code("ENCODING_INVALID")); // suite
  assert.throws(() => decodeEnvelope(mutate(19, 1)), code("ENCODING_INVALID")); // recipient key version
  assert.throws(() => decodeEnvelope(mutate(21, 33)), code("ENCODING_INVALID")); // oversized encap
  assert.throws(() => decodeEnvelope(good.subarray(0, good.length - 1)), code("ENCODING_INVALID"));
  assert.throws(() => decodeEnvelope(new Uint8Array([...good, 0])), code("ENCODING_INVALID"));
  assert.throws(() => decodeEnvelope("0x123"), code("ENCODING_INVALID"));
  assert.throws(
    () => encodeEnvelope({ purpose: "audit", keyVersion: 1n, encapsulatedKey: `0x${"11".repeat(32)}`, ciphertext: `0x${"22".repeat(15)}` }),
    code("ENCODING_INVALID"),
  );
});
