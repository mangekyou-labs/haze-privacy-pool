import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { decodeHazeAddress } from "../sdk/typescript/src/address.ts";
import { openRecipientNote } from "../sdk/typescript/src/envelope.ts";

const HAZE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PROTOCOL = join(HAZE_ROOT, "circuits/vectors/v1/haze-protocol-v1.json");

function loadJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function named(vectors, name) {
  return vectors.positive.find((vector) => vector.name === name);
}

function withoutReadBigUInt64BE(fn) {
  const original = Buffer.prototype.readBigUInt64BE;
  Buffer.prototype.readBigUInt64BE = undefined;
  try {
    return fn();
  } finally {
    Buffer.prototype.readBigUInt64BE = original;
  }
}

test("haze1 decode still works when Buffer.readBigUInt64BE is missing", () => {
  const file = loadJson(PROTOCOL);
  const address = named(file, "haze_address");
  const decoded = withoutReadBigUInt64BE(() => decodeHazeAddress(address.text));
  assert.equal(decoded.chainId, file.primitives.fuji_chain_id);
  assert.equal(decoded.notePublicKey, named(file, "note_public_key").field);
});

test("recipient note opening still works when Buffer.readBigUInt64BE is missing", () => {
  const vector = named(loadJson(PROTOCOL), "recipient_hpke_seal_open");
  const aad = vector.aad.slice(2);
  const at = (offset, length) => `0x${aad.slice(offset * 2, (offset + length) * 2)}`;
  const facts = {
    chainId: BigInt(at(0, 8)),
    pool: at(8, 20),
    poolVersion: at(28, 32),
    applicationId: at(60, 32),
    outputIndex: Number(at(92, 1)),
    commitment: at(93, 32),
  };
  const envelope = { purpose: "recipient", keyVersion: 0n, encapsulatedKey: vector.encapsulated_key, ciphertext: vector.ciphertext };
  const opened = withoutReadBigUInt64BE(() => openRecipientNote({ ...facts, ikm: vector.recipient_ikm, envelope }));
  assert.equal(opened.value, BigInt(vector.plaintext.slice(0, 18)));
  assert.equal(opened.commitment, facts.commitment);
});
