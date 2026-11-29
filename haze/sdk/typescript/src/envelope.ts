/**
 * Haze envelopes: HPKE Base (X25519, HKDF-SHA256, ChaCha20-Poly1305) sealed notes and audit
 * records, plus their wire format. Runs unchanged in Node and the browser (Uint8Array only).
 *
 * The protocol vectors in `circuits/vectors/v1/haze-protocol-v1.json` define every byte here.
 */
import { chacha20poly1305 } from "@noble/ciphers/chacha";
import { x25519 } from "@noble/curves/ed25519";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha2";
import { keccak_256 } from "@noble/hashes/sha3";
import { SdkError, type ProtocolErrorCode } from "./errors.ts";

const RECIPIENT_INFO = "haze/avalanche/v1/recipient-note";
const AUDIT_INFO = "haze/avalanche/v1/audit-record";

const text = new TextEncoder();
const MAGIC = text.encode("HZHP");
const ENVELOPE_VERSION = 1;
const SUITE_IDS = new Uint8Array([0x00, 0x20, 0x00, 0x01, 0x00, 0x03]);
const KEM_SUITE = concat(text.encode("KEM"), SUITE_IDS.subarray(0, 2));
const HPKE_SUITE = concat(text.encode("HPKE"), SUITE_IDS);
const HPKE_LABEL = text.encode("HPKE-v1");
const ENCAP_LEN = 32;
const TAG_LEN = 16;
const FIXED_LEN = 4 + 1 + 1 + 6 + 8 + 2;
const RECIPIENT_PLAINTEXT_LEN = 200;
const RECIPIENT_PLAINTEXT_WITH_SECRET_LEN = RECIPIENT_PLAINTEXT_LEN + 32;

export type EnvelopePurpose = "recipient" | "audit";

/** A decoded envelope. Recipient envelopes always carry key version 0. */
export type Envelope = {
  purpose: EnvelopePurpose;
  keyVersion: bigint;
  encapsulatedKey: string;
  ciphertext: string;
};

/** The note a recipient envelope carries. Byte fields are 0x-prefixed 32-byte hex. */
export type RecipientPlaintext = {
  value: bigint;
  blinding: string;
  notePublicKey: string;
  encryptionKeyHash: string;
  applicationId: string;
  poolVersion: string;
  commitment: string;
  /**
   * Off-vector. Transfers append the recipient's spending secret, making a 232-byte plaintext
   * instead of the 200-byte vector form. This lets the sender spend the note too; it stays
   * until transfers build the output from the recipient's address alone.
   */
  spendingSecret?: string;
};

/** A sealed envelope: its encoded bytes and their keccak256 hash, both 0x hex. */
export type SealedEnvelope = { bytes: string; hash: string };

type Bytes = string | Uint8Array;

export type PoolFacts = {
  chainId: number | bigint;
  pool: string;
  poolVersion: string;
  applicationId: string;
};

type RecipientFacts = PoolFacts & { outputIndex: number; commitment: string };

type AuditFacts = PoolFacts & {
  keyVersion: number | bigint;
  auditDataCommitment: string;
  action: number;
  actionReference: string;
};

// ---------------------------------------------------------------------------------------------
// Byte helpers

function fail(code: ProtocolErrorCode): never {
  throw new SdkError(code);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

function hexToBytes(value: string): Uint8Array {
  if (!/^0x([0-9a-fA-F]{2})*$/.test(value)) {
    fail("ENCODING_INVALID");
  }
  const out = new Uint8Array((value.length - 2) / 2);
  for (let index = 0; index < out.length; index += 1) {
    out[index] = Number.parseInt(value.slice(2 + index * 2, 4 + index * 2), 16);
  }
  return out;
}

function toHex(bytes: Uint8Array): string {
  return `0x${Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

function bytesOf(value: Bytes, length?: number): Uint8Array {
  const bytes = typeof value === "string" ? hexToBytes(value) : value;
  if (length !== undefined && bytes.length !== length) {
    fail("ENCODING_INVALID");
  }
  return bytes;
}

function be(value: number | bigint, length: number): Uint8Array {
  let n = BigInt(value);
  if (n < 0n || n >= 1n << BigInt(length * 8)) {
    fail("ENCODING_INVALID");
  }
  const out = new Uint8Array(length);
  for (let index = length - 1; index >= 0; index -= 1) {
    out[index] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function readBe(bytes: Uint8Array): bigint {
  return bytes.reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);
}

function byte(value: number): Uint8Array {
  if (!Number.isInteger(value)) {
    fail("ENCODING_INVALID");
  }
  return be(value, 1);
}

// ---------------------------------------------------------------------------------------------
// HPKE Base mode (RFC 9180)

function extract(salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  return hmac(sha256, salt.length ? salt : new Uint8Array(32), ikm);
}

function expand(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  const blocks: Uint8Array[] = [];
  let previous: Uint8Array = new Uint8Array(0);
  for (let index = 1; blocks.length * 32 < length; index += 1) {
    previous = hmac(sha256, prk, concat(previous, info, new Uint8Array([index])));
    blocks.push(previous);
  }
  return concat(...blocks).slice(0, length);
}

function labeledExtract(suite: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) {
  return extract(salt, concat(HPKE_LABEL, suite, text.encode(label), ikm));
}

function labeledExpand(suite: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, length: number) {
  return expand(prk, concat(be(length, 2), HPKE_LABEL, suite, text.encode(label), info), length);
}

function keypair(ikm: Bytes): { secret: Uint8Array; publicKey: Uint8Array } {
  const prk = labeledExtract(KEM_SUITE, new Uint8Array(0), "dkp_prk", bytesOf(ikm, 32));
  const secret = labeledExpand(KEM_SUITE, prk, "sk", new Uint8Array(0), 32);
  return { secret, publicKey: x25519.getPublicKey(secret) };
}

function sharedSecret(secret: Uint8Array, peer: Uint8Array, encap: Uint8Array, recipient: Uint8Array) {
  const dh = x25519.scalarMult(secret, peer);
  const prk = labeledExtract(KEM_SUITE, new Uint8Array(0), "eae_prk", dh);
  return labeledExpand(KEM_SUITE, prk, "shared_secret", concat(encap, recipient), 32);
}

function schedule(shared: Uint8Array, info: string) {
  const empty = new Uint8Array(0);
  const pskIdHash = labeledExtract(HPKE_SUITE, empty, "psk_id_hash", empty);
  const infoHash = labeledExtract(HPKE_SUITE, empty, "info_hash", text.encode(info));
  const context = concat(new Uint8Array([0]), pskIdHash, infoHash);
  const secret = labeledExtract(HPKE_SUITE, shared, "secret", empty);
  return {
    key: labeledExpand(HPKE_SUITE, secret, "key", context, 32),
    nonce: labeledExpand(HPKE_SUITE, secret, "base_nonce", context, 12),
  };
}

function seal(recipientPublicKey: Bytes, ephemeralSeed: Bytes, info: string, aad: Uint8Array, plaintext: Uint8Array) {
  const recipient = bytesOf(recipientPublicKey, 32);
  const ephemeral = keypair(ephemeralSeed);
  const { key, nonce } = schedule(sharedSecret(ephemeral.secret, recipient, ephemeral.publicKey, recipient), info);
  return { encap: ephemeral.publicKey, ciphertext: chacha20poly1305(key, nonce, aad).encrypt(plaintext) };
}

/** Returns null when the key, AAD or ciphertext is wrong. */
function open(ikm: Bytes, envelope: Envelope, info: string, aad: Uint8Array): Uint8Array | null {
  const recipient = keypair(ikm);
  try {
    const encap = hexToBytes(envelope.encapsulatedKey);
    const { key, nonce } = schedule(sharedSecret(recipient.secret, encap, encap, recipient.publicKey), info);
    return chacha20poly1305(key, nonce, aad).decrypt(hexToBytes(envelope.ciphertext));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------------------------
// Wire format

function purposeByte(purpose: EnvelopePurpose): number {
  if (purpose === "recipient") return 1;
  if (purpose === "audit") return 2;
  return fail("ENCODING_INVALID");
}

/** Encode an envelope to its wire bytes. Throws ENCODING_INVALID on a malformed envelope. */
export function encodeEnvelope(envelope: Envelope): Uint8Array {
  const purpose = purposeByte(envelope.purpose);
  if (envelope.purpose === "recipient" && envelope.keyVersion !== 0n) {
    fail("ENCODING_INVALID");
  }
  const encap = bytesOf(envelope.encapsulatedKey, ENCAP_LEN);
  const ciphertext = bytesOf(envelope.ciphertext);
  if (ciphertext.length < TAG_LEN) {
    fail("ENCODING_INVALID");
  }
  return concat(
    MAGIC,
    new Uint8Array([ENVELOPE_VERSION, purpose]),
    SUITE_IDS,
    be(envelope.keyVersion, 8),
    be(encap.length, 2),
    encap,
    be(ciphertext.length, 4),
    ciphertext,
  );
}

/**
 * Decode wire bytes. Throws VERSION_UNSUPPORTED on an unknown envelope version and
 * ENCODING_INVALID on anything else malformed.
 */
export function decodeEnvelope(value: Bytes): Envelope {
  const bytes = bytesOf(value);
  if (bytes.length < FIXED_LEN + ENCAP_LEN + 4 + TAG_LEN || !equal(bytes.subarray(0, 4), MAGIC)) {
    fail("ENCODING_INVALID");
  }
  if (bytes[4] !== ENVELOPE_VERSION) {
    fail("VERSION_UNSUPPORTED");
  }
  const purpose: EnvelopePurpose | undefined = bytes[5] === 1 ? "recipient" : bytes[5] === 2 ? "audit" : undefined;
  if (!purpose || !equal(bytes.subarray(6, 12), SUITE_IDS)) {
    fail("ENCODING_INVALID");
  }
  const keyVersion = readBe(bytes.subarray(12, 20));
  const encapLen = Number(readBe(bytes.subarray(20, 22)));
  const encapEnd = FIXED_LEN + encapLen;
  if (encapLen !== ENCAP_LEN || bytes.length < encapEnd + 4) {
    fail("ENCODING_INVALID");
  }
  const ciphertextLen = Number(readBe(bytes.subarray(encapEnd, encapEnd + 4)));
  if (bytes.length !== encapEnd + 4 + ciphertextLen) {
    fail("ENCODING_INVALID");
  }
  const envelope: Envelope = {
    purpose,
    keyVersion,
    encapsulatedKey: toHex(bytes.subarray(FIXED_LEN, encapEnd)),
    ciphertext: toHex(bytes.subarray(encapEnd + 4)),
  };
  encodeEnvelope(envelope);
  return envelope;
}

/** keccak256 of the encoded envelope, as 0x hex. */
export function envelopeHash(envelope: Envelope | Bytes): string {
  const bytes = typeof envelope === "object" && "purpose" in envelope ? encodeEnvelope(envelope) : bytesOf(envelope);
  return toHex(keccak_256(bytes));
}

function sealed(envelope: Envelope): SealedEnvelope {
  const bytes = encodeEnvelope(envelope);
  return { bytes: toHex(bytes), hash: toHex(keccak_256(bytes)) };
}

function decodeAs(value: Envelope | Bytes, purpose: EnvelopePurpose): Envelope {
  const envelope = typeof value === "object" && "purpose" in value ? value : decodeEnvelope(value);
  if (envelope.purpose !== purpose) {
    fail("ENCODING_INVALID");
  }
  encodeEnvelope(envelope);
  return envelope;
}

// ---------------------------------------------------------------------------------------------
// AAD and plaintext layouts

function poolAad(facts: PoolFacts): Uint8Array {
  return concat(
    be(facts.chainId, 8),
    bytesOf(facts.pool, 20),
    bytesOf(facts.poolVersion, 32),
    bytesOf(facts.applicationId, 32),
  );
}

function recipientAad(facts: RecipientFacts): Uint8Array {
  return concat(poolAad(facts), byte(facts.outputIndex), bytesOf(facts.commitment, 32), byte(ENVELOPE_VERSION));
}

function auditAad(facts: AuditFacts): Uint8Array {
  return concat(
    poolAad(facts),
    be(facts.keyVersion, 8),
    bytesOf(facts.auditDataCommitment, 32),
    byte(facts.action),
    bytesOf(facts.actionReference, 32),
  );
}

function encodeRecipientPlaintext(note: RecipientPlaintext): Uint8Array {
  return concat(
    be(note.value, 8),
    bytesOf(note.blinding, 32),
    bytesOf(note.notePublicKey, 32),
    bytesOf(note.encryptionKeyHash, 32),
    bytesOf(note.applicationId, 32),
    bytesOf(note.poolVersion, 32),
    bytesOf(note.commitment, 32),
    note.spendingSecret === undefined ? new Uint8Array() : bytesOf(note.spendingSecret, 32),
  );
}

function parseRecipientPlaintext(bytes: Uint8Array): RecipientPlaintext {
  if (bytes.length !== RECIPIENT_PLAINTEXT_LEN && bytes.length !== RECIPIENT_PLAINTEXT_WITH_SECRET_LEN) {
    fail("ENCODING_INVALID");
  }
  const field = (start: number) => toHex(bytes.subarray(start, start + 32));
  const note: RecipientPlaintext = {
    value: readBe(bytes.subarray(0, 8)),
    blinding: field(8),
    notePublicKey: field(40),
    encryptionKeyHash: field(72),
    applicationId: field(104),
    poolVersion: field(136),
    commitment: field(168),
  };
  if (bytes.length === RECIPIENT_PLAINTEXT_WITH_SECRET_LEN) {
    note.spendingSecret = field(200);
  }
  return note;
}

// ---------------------------------------------------------------------------------------------
// Interface

/** The X25519 public key an envelope sealed to this 32-byte IKM must target, as 0x hex. */
export function deriveEnvelopePublicKey(ikm: Bytes): string {
  return toHex(keypair(ikm).publicKey);
}

/**
 * Seal a note to a recipient's X25519 public key for one output slot. The AAD binds the chain,
 * pool, pool version, application, output index and commitment; the note must agree with them.
 * Throws ENCODING_INVALID on malformed input.
 */
export function sealRecipientNote(
  input: RecipientFacts & { recipientPublicKey: Bytes; ephemeralSeed: Bytes; note: RecipientPlaintext },
): SealedEnvelope {
  checkRecipientNote(input.note, input);
  const { encap, ciphertext } = seal(
    input.recipientPublicKey,
    input.ephemeralSeed,
    RECIPIENT_INFO,
    recipientAad(input),
    encodeRecipientPlaintext(input.note),
  );
  return sealed({ purpose: "recipient", keyVersion: 0n, encapsulatedKey: toHex(encap), ciphertext: toHex(ciphertext) });
}

/**
 * Open a recipient envelope with the recipient's IKM. Returns null when the envelope was not
 * sealed to this key for these facts. Throws ENCODING_INVALID on malformed bytes or plaintext,
 * and APPLICATION_MISMATCH, POOL_VERSION_MISMATCH or COMMITMENT_MISMATCH when the note
 * disagrees with the facts it was bound to.
 */
export function openRecipientNote(
  input: RecipientFacts & { ikm: Bytes; envelope: Envelope | Bytes },
): RecipientPlaintext | null {
  const envelope = decodeAs(input.envelope, "recipient");
  const plaintext = open(input.ikm, envelope, RECIPIENT_INFO, recipientAad(input));
  if (!plaintext) {
    return null;
  }
  const note = parseRecipientPlaintext(plaintext);
  checkRecipientNote(note, input);
  return note;
}

function checkRecipientNote(note: RecipientPlaintext, facts: RecipientFacts) {
  const same = (a: string, b: string) => equal(bytesOf(a, 32), bytesOf(b, 32));
  if (!same(note.applicationId, facts.applicationId)) fail("APPLICATION_MISMATCH");
  if (!same(note.poolVersion, facts.poolVersion)) fail("POOL_VERSION_MISMATCH");
  if (!same(note.commitment, facts.commitment)) fail("COMMITMENT_MISMATCH");
}

/** Seal an audit record to the audit key. Throws ENCODING_INVALID on malformed input. */
export function sealAuditRecord(
  input: AuditFacts & { recipientPublicKey: Bytes; ephemeralSeed: Bytes; plaintext: Bytes },
): SealedEnvelope {
  const { encap, ciphertext } = seal(
    input.recipientPublicKey,
    input.ephemeralSeed,
    AUDIT_INFO,
    auditAad(input),
    bytesOf(input.plaintext),
  );
  return sealed({
    purpose: "audit",
    keyVersion: BigInt(input.keyVersion),
    encapsulatedKey: toHex(encap),
    ciphertext: toHex(ciphertext),
  });
}

/**
 * Open an audit envelope with the audit IKM. Returns the record bytes, or null when the
 * envelope was not sealed to this key for these facts. Throws ENCODING_INVALID on malformed
 * bytes or when the envelope's key version differs from `keyVersion`.
 */
export function openAuditRecord(input: AuditFacts & { ikm: Bytes; envelope: Envelope | Bytes }): Uint8Array | null {
  const envelope = decodeAs(input.envelope, "audit");
  if (envelope.keyVersion !== BigInt(input.keyVersion)) {
    fail("ENCODING_INVALID");
  }
  return open(input.ikm, envelope, AUDIT_INFO, auditAad(input));
}
