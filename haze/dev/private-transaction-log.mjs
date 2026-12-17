import { sealRecipientNote } from "../sdk/typescript/src/envelope.ts";
import { PRIVATE_TRANSACTION_TOPIC } from "../sdk/typescript/src/fuji-reconciliation.ts";
import { noteCommitment } from "../sdk/typescript/src/note.ts";

const ZERO = `0x${"00".repeat(32)}`;
const word = (value) => BigInt(value).toString(16).padStart(64, "0");
const field = (n) => `0x${word(n)}`;

function bytesArg(hex) {
  const raw = (hex ?? "0x").replace(/^0x/, "");
  return word(raw.length / 2) + raw.padEnd(Math.ceil(raw.length / 64) * 64, "0");
}

/** ABI-encode a PrivateTransaction log the way HazePool emits it. */
export function privateTransactionLog({ pool, applicationId, block, logIndex = 0, action = 2, nullifiers = [ZERO, ZERO], outputs = [] }) {
  const [out0 = {}, out1 = {}] = outputs;
  const head = [1, 1, 7, nullifiers[0], nullifiers[1], out0.commitment ?? ZERO, out1.commitment ?? ZERO, 0, 0, 0, 0, 0, 0].map(word);
  const tails = [out0.envelope, out1.envelope, "0x"].map(bytesArg);
  let offset = 16 * 32;
  const offsets = tails.map((tail) => { const at = offset; offset += tail.length / 2; return word(at); });
  return {
    address: pool,
    topics: [PRIVATE_TRANSACTION_TOPIC, applicationId, field(action), field(0xabc)],
    data: `0x${[...head, ...offsets, ...tails].join("")}`,
    blockNumber: `0x${block.toString(16)}`,
    logIndex: `0x${logIndex.toString(16)}`,
    transactionHash: field(block * 100 + logIndex),
  };
}

/** A deposit log at block 42 carrying one 1 USDC note for `account`, sealed to its key. */
export function depositLog(account, binding) {
  const blinding = `0x${"00".repeat(31)}02`;
  const value = 1_000_000n;
  const commitment = noteCommitment({
    ...binding,
    value,
    ownerNotePublicKey: account.notePublicKey,
    ownerEncryptionKeyHash: account.encryptionKeyHash,
    blinding,
  });
  const sealed = sealRecipientNote({
    ...binding,
    outputIndex: 0,
    commitment,
    recipientPublicKey: account.x25519PublicKey,
    ephemeralSeed: `0x${"61".repeat(32)}`,
    note: {
      value,
      blinding,
      notePublicKey: account.notePublicKey,
      encryptionKeyHash: account.encryptionKeyHash,
      applicationId: binding.applicationId,
      poolVersion: binding.poolVersion,
      commitment,
      spendingSecret: account.spendingSecret,
    },
  });
  return privateTransactionLog({
    pool: binding.pool,
    applicationId: binding.applicationId,
    block: 42,
    action: 1,
    outputs: [{ commitment, envelope: sealed.bytes }],
  });
}
