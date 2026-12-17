import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { encodeBrowserAuditRecord } from "../sdk/typescript/src/browser-audit.ts";
import { buildFixtureDepositWitness } from "../dev/operator-circuit-witness.mjs";

const vectors = JSON.parse(readFileSync(new URL("../circuits/vectors/v1/haze-protocol-v1.json", import.meta.url)));
const named = (name) => vectors.positive.find((entry) => entry.name === name);
const hex = (value) => `0x${Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;

test("browser audit CBOR matches the frozen Rust canonical record", () => {
  const vector = named("audit_hpke_seal_open");
  const witness = buildFixtureDepositWitness();
  const recipientHash = named("recipient_envelope_hash").hash;
  const facts = { ...witness.auditFacts, recipientCiphertextHashes: [recipientHash, witness.auditFacts.recipientCiphertextHashes[1]] };
  assert.equal(hex(encodeBrowserAuditRecord(facts, new TextEncoder().encode("case-1"))), vector.plaintext);
});
