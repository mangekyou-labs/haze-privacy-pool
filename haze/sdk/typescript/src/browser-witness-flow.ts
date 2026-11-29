import { toHex } from "./abi.ts";
import { encodeBrowserAuditRecord, type BrowserAuditFacts } from "./browser-audit.ts";
import { generateBrowserSecrets, type BrowserSecrets } from "./browser-prover.ts";
import { sealAuditRecord, sealRecipientNote, type SealedEnvelope } from "./envelope.ts";
import { BN254_R, fieldToHex } from "./field.ts";
import { notePublicKey } from "./note.ts";
import { decodeHazeAddress, requireAddressBinding, type HazeAddress } from "./address.ts";
import { SdkError } from "./errors.ts";
type Witness = { circom: Record<string, any>; auditFacts: BrowserAuditFacts; actionReference: string; note: Record<string, any> | null; recipientNote?: Record<string, any> | null; membershipRoot: string; envelopes: Record<string, string> };
type WitnessFactory = (input: Record<string, unknown>) => Witness;
type PoolInput = { chainId: number; pool: string; poolVersion: string; applicationId: string };
const NO_ENVELOPE: SealedEnvelope = { hash: `0x${"00".repeat(32)}`, bytes: "0x" };
/** Stand-in until the real audit envelope is sealed; keeps the witness off its node:crypto dev-key fallback. The final build always overrides it. */
const PENDING_AUDIT_ENVELOPE = NO_ENVELOPE;

/** The account that owns the notes an operation creates for itself, so a scan can recover them. */
export type NoteOwner = { spendingSecret: string; x25519PublicKey: string };

function nonzeroField(bytes: Uint8Array) { return fieldToHex((BigInt(toHex(bytes)) % (BN254_R - 1n)) + 1n); }
/** Witness values may be hex or decimal field strings; envelopes need 32-byte hex. */
function hex32(value: unknown) {
  const raw = String(value ?? "");
  if (raw === "") throw new SdkError("ENCODING_INVALID");
  return raw.startsWith("0x") ? raw : fieldToHex(BigInt(raw));
}
function isZeroCommitment(value: string) { return value === "" || value === "0" || value === `0x${"00".repeat(32)}`; }
function poolFacts(input: PoolInput) { return { chainId: input.chainId, pool: input.pool, poolVersion: input.poolVersion, applicationId: input.applicationId }; }
function sealAudit(input: PoolInput & { auditPublicKey: Uint8Array; auditKeyVersion: bigint; caseTag: Uint8Array }, draft: Witness, secrets: BrowserSecrets) {
  return sealAuditRecord({
    ...poolFacts(input),
    keyVersion: input.auditKeyVersion,
    auditDataCommitment: hex32(draft.circom.auditDataCommitment),
    action: draft.auditFacts.action,
    actionReference: toHex(secrets.actionReference),
    recipientPublicKey: input.auditPublicKey,
    ephemeralSeed: secrets.auditHpkeSeed,
    plaintext: encodeBrowserAuditRecord(draft.auditFacts, input.caseTag),
  });
}

/**
 * Seal an output the operation's own account keeps (a deposit, swap output or transfer change).
 * It carries the spending secret, so a scan can recover it without any local copy.
 */
function sealOwnNote(
  input: PoolInput & { owner: NoteOwner },
  outputIndex: number,
  commitment: string,
  ephemeralSeed: Uint8Array,
  note: { value: bigint; blinding: string; notePublicKey: string; encryptionKeyHash: string },
) {
  if (note.notePublicKey.toLowerCase() !== notePublicKey(input.owner.spendingSecret).toLowerCase()) throw new Error("NOTE_OWNER_MISMATCH");
  return sealRecipientNote({
    ...poolFacts(input), outputIndex, commitment, recipientPublicKey: input.owner.x25519PublicKey, ephemeralSeed,
    note: { ...note, applicationId: input.applicationId, poolVersion: input.poolVersion, commitment, spendingSecret: input.owner.spendingSecret },
  });
}

/** Construct recipient and audit envelopes around canonical witness facts, entirely in the browser. */
export function buildSealedBrowserWitness(input: {
  buildWitness: WitnessFactory; witnessInput: Record<string, unknown>; chainId: number; pool: string; poolVersion: string; applicationId: string;
  auditPublicKey: Uint8Array; auditKeyVersion: bigint; caseTag: Uint8Array; owner: NoteOwner; browserCrypto?: Pick<Crypto, "getRandomValues">; secrets?: BrowserSecrets;
}) {
  const secrets = input.secrets ?? generateBrowserSecrets(input.browserCrypto);
  const blinding = nonzeroField(secrets.blinding);
  const actionReference = toHex(secrets.actionReference); const auditSalt = nonzeroField(secrets.auditSalt);
  const { spendingSecret, x25519PublicKey: x25519 } = input.owner;
  const base = { ...input.witnessInput, secret: spendingSecret, blinding, x25519, actionReference, auditSalt, auditEnvelope: PENDING_AUDIT_ENVELOPE };
  const initial = input.buildWitness(base);
  const note = initial.note as Record<string, string | number>;
  const recipient = isZeroCommitment(String(initial.circom?.outputCommitment0 ?? ""))
    ? NO_ENVELOPE
    : sealOwnNote(input, 0, hex32(note.commitment), secrets.recipientHpkeSeed, {
      value: BigInt(note.value), blinding, notePublicKey: hex32(note.npk), encryptionKeyHash: hex32(note.enc),
    });
  const draft = input.buildWitness({ ...base, recipientEnvelope0: recipient });
  const audit = sealAudit(input, draft, secrets);
  const final = input.buildWitness({ ...base, recipientEnvelope0: recipient, auditEnvelope: audit });
  if (final.actionReference.toLowerCase() !== actionReference.toLowerCase() || final.auditFacts.actionReference.toLowerCase() !== actionReference.toLowerCase()
    || final.envelopes.recipientCiphertextHash0.toLowerCase() !== recipient.hash.toLowerCase() || final.envelopes.auditCiphertextHash.toLowerCase() !== audit.hash.toLowerCase()
    || final.circom.auditDataCommitment.toLowerCase() !== draft.circom.auditDataCommitment.toLowerCase()) throw new Error("WITNESS_BINDING_MISMATCH");
  return { witness: final, secrets, recipientEnvelope: recipient, auditEnvelope: audit };
}

/** Construct sealed recipient and audit envelopes for a private transfer (action 2). */
export function buildSealedBrowserTransferWitness(input: {
  buildWitness: WitnessFactory;
  witnessInput?: Record<string, unknown>;
  note: Record<string, unknown>;
  sendAmount: number | bigint;
  recipientAddress: string | HazeAddress;
  chainId: number;
  pool: string;
  poolVersion: string;
  applicationId: string;
  auditPublicKey: Uint8Array;
  auditKeyVersion: bigint;
  caseTag: Uint8Array;
  owner: NoteOwner;
  browserCrypto?: Pick<Crypto, "getRandomValues">;
  secrets?: BrowserSecrets;
  membershipLeaves?: Array<{ npk: string; enc: string }>;
  treeLeaves?: Array<{ leafIndex: number; commitment: string }>;
}) {
  if (!input.note || typeof input.note !== "object" || !input.note.secret || input.note.value === undefined) {
    throw new Error("DEPOSIT_NOTE_REQUIRED");
  }
  const noteValue = Number(input.note.value);
  const sendAmount = Number(input.sendAmount);
  if (!Number.isSafeInteger(sendAmount) || sendAmount <= 0 || sendAmount > noteValue) {
    throw new SdkError("ENCODING_INVALID");
  }
  const recipient =
    typeof input.recipientAddress === "string"
      ? decodeHazeAddress(input.recipientAddress)
      : input.recipientAddress;
  requireAddressBinding(recipient, {
    chainId: input.chainId,
    applicationId: input.applicationId,
    poolVersion: input.poolVersion,
  });

  const secrets = input.secrets ?? generateBrowserSecrets(input.browserCrypto);
  const actionReference = toHex(secrets.actionReference);
  const auditSalt = nonzeroField(secrets.auditSalt);
  const recipientSecret = nonzeroField(secrets.recipientNoteSecret);
  const recipientBlinding = nonzeroField(secrets.recipientBlinding);
  const changeSecret = input.owner.spendingSecret;
  const changeBlinding = nonzeroField(secrets.blinding);
  const changeX25519 = input.owner.x25519PublicKey;

  const base = {
    ...input.witnessInput,
    pool: input.pool,
    poolVersion: input.poolVersion,
    applicationId: input.applicationId,
    note: input.note,
    sendAmount,
    recipientX25519: recipient.x25519PublicKey,
    recipientSecret,
    recipientBlinding,
    changeSecret,
    changeBlinding,
    changeX25519,
    actionReference,
    auditSalt,
    auditEnvelope: PENDING_AUDIT_ENVELOPE,
    treeLeaves: input.treeLeaves,
    membershipLeaves: input.membershipLeaves,
  };
  const initial = input.buildWitness(base);

  const outCommitment0 = hex32(initial.circom?.outputCommitment0);
  const recipientEnvelope0 = sealRecipientNote({
    ...poolFacts(input),
    outputIndex: 0,
    commitment: outCommitment0,
    recipientPublicKey: recipient.x25519PublicKey,
    ephemeralSeed: secrets.recipientHpkeSeed,
    note: {
      value: BigInt(sendAmount),
      blinding: recipientBlinding,
      notePublicKey: hex32(initial.recipientNote?.npk ?? recipient.notePublicKey),
      encryptionKeyHash: hex32(initial.recipientNote?.enc),
      applicationId: input.applicationId,
      poolVersion: input.poolVersion,
      commitment: outCommitment0,
      spendingSecret: recipientSecret,
    },
  });

  const outCommitment1 = String(initial.circom?.outputCommitment1 ?? "");
  const recipientEnvelope1 = isZeroCommitment(outCommitment1)
    ? NO_ENVELOPE
    : sealOwnNote(input, 1, hex32(outCommitment1), secrets.changeHpkeSeed, {
        value: BigInt(noteValue - sendAmount),
        blinding: changeBlinding,
        notePublicKey: hex32(initial.note?.npk),
        encryptionKeyHash: hex32(initial.note?.enc),
      });

  const draft = input.buildWitness({
    ...base,
    recipientEnvelope0,
    recipientEnvelope1,
  });
  const audit = sealAudit(input, draft, secrets);
  const final = input.buildWitness({
    ...base,
    recipientEnvelope0,
    recipientEnvelope1,
    auditEnvelope: audit,
  });
  if (
    final.actionReference.toLowerCase() !== actionReference.toLowerCase() ||
    final.auditFacts.actionReference.toLowerCase() !== actionReference.toLowerCase() ||
    final.envelopes.recipientCiphertextHash0.toLowerCase() !== recipientEnvelope0.hash.toLowerCase() ||
    final.envelopes.recipientCiphertextHash1.toLowerCase() !== recipientEnvelope1.hash.toLowerCase() ||
    final.envelopes.auditCiphertextHash.toLowerCase() !== audit.hash.toLowerCase() ||
    final.circom.auditDataCommitment.toLowerCase() !== draft.circom.auditDataCommitment.toLowerCase()
  ) {
    throw new Error("WITNESS_BINDING_MISMATCH");
  }
  return {
    witness: final,
    secrets,
    recipientEnvelope0,
    recipientEnvelope1,
    auditEnvelope: audit,
  };
}
