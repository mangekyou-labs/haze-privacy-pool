import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import {
  decodeHazeAddress,
  encodeHazeAddress,
  encodeHazeAddressBytes,
  requireAddressBinding,
} from "../sdk/typescript/src/address.ts";
import { PROTOCOL_ERROR_CODES, SdkError } from "../sdk/typescript/src/errors.ts";
import {
  decodeEnvelope,
  encodeEnvelope,
  envelopeHash,
  openRecipientNote,
} from "../sdk/typescript/src/envelope.ts";
import { encryptionKeyHash, noteCommitment, notePublicKey } from "../sdk/typescript/src/note.ts";
import { deriveShieldedAccount } from "../sdk/typescript/src/prover.ts";
import { deriveVaultAccount } from "../sdk/typescript/src/vault.ts";

const HAZE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PROTOCOL = join(HAZE_ROOT, "circuits/vectors/v1/haze-protocol-v1.json");
const PROVER = join(HAZE_ROOT, "circuits/vectors/v1/haze-prover-v1.json");

function loadJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function named(vectors, name) {
  return vectors.positive.find((vector) => vector.name === name);
}

function namedNegative(vectors, name) {
  return vectors.negative.find((vector) => vector.name === name);
}

function hex(bytes) {
  return `0x${Buffer.from(bytes).toString("hex")}`;
}

function parseHex(value) {
  return Buffer.from(value.replace(/^0x/, ""), "hex");
}

function throwsCode(fn, code) {
  assert.throws(fn, (error) => {
    assert.equal(error instanceof SdkError, true);
    assert.equal(error.code, code);
    return true;
  });
}

function fixtureBinding() {
  return {
    chainId: 43113,
    pool: "0x1111111111111111111111111111111111111111",
    applicationId: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    poolVersion: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  };
}

function fixtureRequest() {
  return {
    ...fixtureBinding(),
    wallet: "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
    signingKey: "0x0000000000000000000000000000000000000000000000000000000000000001",
  };
}

function protocolAddressParts(file) {
  const address = named(file, "haze_address");
  return {
    chainId: file.primitives.fuji_chain_id,
    applicationId: fixtureBinding().applicationId,
    poolVersion: fixtureBinding().poolVersion,
    notePublicKey: named(file, "note_public_key").field,
    x25519PublicKey: "0x851fe1e88c633c75d58459b39cdd10b0ea81d42ef73d36cc46ea05eb2de45947",
    text: address.text,
    bytes: address.bytes,
  };
}

test("protocol error taxonomy includes commitment and recovery codes", () => {
  assert.equal(PROTOCOL_ERROR_CODES.includes("COMMITMENT_MISMATCH"), true);
  assert.equal(PROTOCOL_ERROR_CODES.includes("RECOVERY_UNSUPPORTED"), true);
});

test("TypeScript encodes and decodes the committed haze1 address", () => {
  const file = loadJson(PROTOCOL);
  const parts = protocolAddressParts(file);
  const decoded = decodeHazeAddress(parts.text);
  assert.equal(decoded.chainId, parts.chainId);
  assert.equal(decoded.applicationId, parts.applicationId);
  assert.equal(decoded.poolVersion, parts.poolVersion);
  assert.equal(decoded.notePublicKey, parts.notePublicKey);
  assert.equal(decoded.x25519PublicKey, parts.x25519PublicKey);
  assert.equal(encodeHazeAddress(decoded), parts.text);
  assert.equal(hex(encodeHazeAddressBytes(decoded)), parts.bytes);
  assert.doesNotThrow(() =>
    requireAddressBinding(decoded, {
      chainId: parts.chainId,
      applicationId: parts.applicationId,
      poolVersion: parts.poolVersion,
    }),
  );
});

test("Haze address codec rejects padding, low-order keys, and binding drift", () => {
  const file = loadJson(PROTOCOL);
  const padded = namedNegative(file, "padded_haze_address");
  throwsCode(() => decodeHazeAddress(padded.input), padded.reason);
  const parts = protocolAddressParts(file);
  const decoded = decodeHazeAddress(parts.text);
  throwsCode(
    () =>
      requireAddressBinding(decoded, {
        chainId: file.primitives.c_chain_id,
        applicationId: parts.applicationId,
        poolVersion: parts.poolVersion,
      }),
    "CHAIN_MISMATCH",
  );
  throwsCode(
    () =>
      requireAddressBinding(decoded, {
        chainId: parts.chainId,
        applicationId: `0x${"11".repeat(32)}`,
        poolVersion: parts.poolVersion,
      }),
    "APPLICATION_MISMATCH",
  );
  throwsCode(
    () =>
      requireAddressBinding(decoded, {
        chainId: parts.chainId,
        applicationId: parts.applicationId,
        poolVersion: `0x${"22".repeat(32)}`,
      }),
    "POOL_VERSION_MISMATCH",
  );
  const lowOrder = namedNegative(file, "low_order_x25519");
  throwsCode(
    () =>
      encodeHazeAddress({
        chainId: parts.chainId,
        applicationId: parts.applicationId,
        poolVersion: parts.poolVersion,
        notePublicKey: parts.notePublicKey,
        x25519PublicKey: lowOrder.input,
      }),
    lowOrder.reason,
  );
});

/** The recipient vector's facts, read back out of its AAD. */
function vectorRecipientFacts(sealed) {
  const aad = Buffer.from(parseHex(sealed.aad));
  assert.equal(aad.length, 126);
  assert.equal(aad[125], 1);
  return {
    chainId: aad.readBigUInt64BE(0),
    pool: hex(aad.subarray(8, 28)),
    poolVersion: hex(aad.subarray(28, 60)),
    applicationId: hex(aad.subarray(60, 92)),
    outputIndex: aad[92],
    commitment: hex(aad.subarray(93, 125)),
  };
}

function vectorRecipientEnvelope(sealed) {
  return {
    purpose: "recipient",
    keyVersion: 0n,
    encapsulatedKey: sealed.encapsulated_key,
    ciphertext: sealed.ciphertext,
  };
}

test("TypeScript opens the committed recipient HPKE envelope and hashes the dummy frame", () => {
  const file = loadJson(PROTOCOL);
  const sealed = named(file, "recipient_hpke_seal_open");
  const parsed = openRecipientNote({
    ...vectorRecipientFacts(sealed),
    ikm: sealed.recipient_ikm,
    envelope: vectorRecipientEnvelope(sealed),
  });
  assert.ok(parsed);
  assert.equal(parsed.value, 1_000_000n);
  assert.equal(parsed.notePublicKey, named(file, "note_public_key").field);
  assert.equal(parsed.encryptionKeyHash, named(file, "encryption_key_hash").field);
  assert.equal(parsed.commitment, named(file, "note_commitment").field);

  const dummy = {
    purpose: "recipient",
    keyVersion: 0n,
    encapsulatedKey: hex(Buffer.alloc(32, 0x11)),
    ciphertext: hex(Buffer.alloc(48, 0x22)),
  };
  assert.equal(envelopeHash(dummy), named(file, "recipient_envelope_hash").hash);
  const encoded = encodeEnvelope(dummy);
  const parsedEnvelope = decodeEnvelope(encoded);
  assert.equal(parsedEnvelope.purpose, "recipient");
  assert.equal(parsedEnvelope.keyVersion, 0n);
  assert.equal(envelopeHash(parsedEnvelope), named(file, "recipient_envelope_hash").hash);
});

test("recipient HPKE open rejects a tampered AAD", () => {
  const file = loadJson(PROTOCOL);
  const sealed = named(file, "recipient_hpke_seal_open");
  const facts = vectorRecipientFacts(sealed);
  const commitment = Buffer.from(parseHex(facts.commitment));
  commitment[commitment.length - 1] ^= 0x01;
  assert.equal(
    openRecipientNote({
      ...facts,
      commitment: hex(commitment),
      ikm: sealed.recipient_ikm,
      envelope: vectorRecipientEnvelope(sealed),
    }),
    null,
  );
});

test("TypeScript recomputes note keys and the committed note commitment", () => {
  const file = loadJson(PROTOCOL);
  const spendingSecret = `0x${"00".repeat(31)}01`;
  const blinding = `0x${"00".repeat(31)}02`;
  const x25519 = "0x851fe1e88c633c75d58459b39cdd10b0ea81d42ef73d36cc46ea05eb2de45947";
  assert.equal(notePublicKey(spendingSecret), named(file, "note_public_key").field);
  assert.equal(encryptionKeyHash(x25519), named(file, "encryption_key_hash").field);
  assert.equal(
    noteCommitment({
      ...fixtureBinding(),
      value: 1_000_000n,
      ownerNotePublicKey: named(file, "note_public_key").field,
      ownerEncryptionKeyHash: named(file, "encryption_key_hash").field,
      blinding,
    }),
    named(file, "note_commitment").field,
  );
  throwsCode(() => noteCommitment({
    ...fixtureBinding(),
    value: 1_000_000n,
    ownerNotePublicKey: named(file, "note_public_key").field,
    ownerEncryptionKeyHash: named(file, "encryption_key_hash").field,
    blinding: `0x${"00".repeat(32)}`,
  }), "FIELD_OUT_OF_RANGE");
});

test("wallet-derived vault account matches prover note and encryption keys", () => {
  const expected = loadJson(PROVER);
  const account = deriveVaultAccount(fixtureRequest());
  const fromProver = deriveShieldedAccount(fixtureRequest());
  assert.equal(account.spendingSecret, expected.spendingSecret);
  assert.equal(account.x25519PublicKey, expected.x25519PublicKey);
  assert.equal(account.localVaultKey, expected.localVaultKey);
  assert.equal(account.notePublicKey, expected.notePublicKey);
  assert.equal(account.encryptionKeyHash, expected.encryptionKeyHash);
  assert.equal(account.notePublicKey, notePublicKey(fromProver.spendingSecret));
  assert.equal(account.encryptionKeyHash, encryptionKeyHash(fromProver.x25519PublicKey));
  assert.equal(account.x25519Secret.length, 66);
  assert.notEqual(account.x25519Secret, account.spendingSecret);
});

test("smart-contract wallets fail closed with RECOVERY_UNSUPPORTED", () => {
  throwsCode(
    () => deriveVaultAccount({ ...fixtureRequest(), recoveryAdapter: "smart-wallet" }),
    "RECOVERY_UNSUPPORTED",
  );
});
