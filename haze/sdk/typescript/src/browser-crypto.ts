import { secp256k1 } from "@noble/curves/secp256k1";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha2";
import { keccak_256 } from "@noble/hashes/sha3";
import { hexToBuf, toHex } from "./abi.ts";
import { deriveEnvelopePublicKey } from "./envelope.ts";
const text = new TextEncoder();

function fail(code: string): never { throw new Error(code); }
function concat(...parts: Uint8Array[]) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}
function extract(salt: Uint8Array, ikm: Uint8Array) { return hmac(sha256, salt.length ? salt : new Uint8Array(32), ikm); }
function expand(prk: Uint8Array, info: Uint8Array, length: number) {
  let previous = new Uint8Array(); const output: Uint8Array[] = [];
  for (let index = 1; output.reduce((n, part) => n + part.length, 0) < length; index += 1) {
    previous = Uint8Array.from(hmac(sha256, prk, concat(previous, info, Uint8Array.of(index))));
    output.push(previous);
  }
  return concat(...output).slice(0, length);
}

const DOMAIN_TYPE = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
const KEY_DOMAIN_NAME = "Haze Shielded Account";
const KEY_DOMAIN_VERSION = "1";
const KEY_TYPE = "HazeKeyDerivation(address wallet,bytes32 applicationId,bytes32 poolVersion)";
const SPENDING_SECRET_LABEL = "haze/avalanche/v1/hkdf/spending-secret";
const X25519_LABEL = "haze/avalanche/v1/hkdf/x25519";
const LOCAL_VAULT_LABEL = "haze/avalanche/v1/hkdf/local-vault";
const MEMBERSHIP_BLINDING_LABEL = "haze/avalanche/v1/hkdf/membership-blinding";
const BN254_R_BYTES = hexToBuf("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001");

function pad32(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(32);
  out.set(bytes, 32 - bytes.length);
  return out;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < a.length; i++) {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  return 0;
}

function deriveSpendingSecretBytes(ikm: Uint8Array): { spendingSecret: string; spendingCounter: number } {
  for (let counter = 0; counter < 256; counter += 1) {
    const candidate = deriveLabeled(ikm, SPENDING_SECRET_LABEL, counter);
    if (candidate.every((b) => b === 0)) continue;
    if (compareBytes(candidate, BN254_R_BYTES) >= 0) continue;
    return { spendingSecret: toHex(candidate), spendingCounter: counter };
  }
  fail("UNSUPPORTED_RECOVERY");
}

function deriveLabeled(ikm: Uint8Array, label: string, counter: number): Uint8Array {
  const info = new Uint8Array(label.length + 4);
  info.set(text.encode(label), 0);
  const view = new DataView(info.buffer, info.byteOffset, info.byteLength);
  view.setUint32(label.length, counter, false);
  const prk = extract(new Uint8Array(32), ikm);
  return expand(prk, info, 32);
}

export type BrowserShieldedAccount = {
  wallet: string;
  spendingSecret: string;
  spendingCounter: number;
  x25519PublicKey: string;
  x25519Secret: string;
  localVaultKey: string;
  membershipBlinding: string;
};

export function deriveBrowserShieldedAccountFromSignature(request: {
  signature: string | Uint8Array;
  wallet: string;
  chainId: number;
  pool: string;
  applicationId: string;
  poolVersion: string;
}): BrowserShieldedAccount {
  const sep = keccak_256(concat(
    keccak_256(text.encode(DOMAIN_TYPE)),
    keccak_256(text.encode(KEY_DOMAIN_NAME)),
    keccak_256(text.encode(KEY_DOMAIN_VERSION)),
    pad32(hexToBuf(`0x${request.chainId.toString(16)}`)),
    pad32(hexToBuf(request.pool)),
  ));
  const structHash = keccak_256(concat(
    keccak_256(text.encode(KEY_TYPE)),
    pad32(hexToBuf(request.wallet)),
    hexToBuf(request.applicationId),
    hexToBuf(request.poolVersion),
  ));
  const digest = keccak_256(concat(Uint8Array.of(0x19, 0x01), sep, structHash));

  const rawSig = typeof request.signature === "string" ? hexToBuf(request.signature) : request.signature;
  if (rawSig.length !== 65) fail("UNSUPPORTED_RECOVERY");
  let v = rawSig[64];
  if (v >= 27) v -= 27;
  if (v > 1) fail("UNSUPPORTED_RECOVERY");

  const normalized = new Uint8Array(65);
  normalized.set(rawSig.subarray(0, 64), 0);
  normalized[64] = v;

  const recovered = secp256k1.Signature.fromCompact(normalized.subarray(0, 64))
    .addRecoveryBit(normalized[64])
    .recoverPublicKey(digest)
    .toRawBytes(false);
  const recoveredAddr = toHex(keccak_256(recovered.subarray(1)).subarray(12));
  if (recoveredAddr.toLowerCase() !== request.wallet.toLowerCase()) {
    fail("UNSUPPORTED_RECOVERY");
  }

  const spending = deriveSpendingSecretBytes(normalized);
  const x25519Secret = deriveLabeled(normalized, X25519_LABEL, 0);

  return {
    wallet: request.wallet.toLowerCase(),
    spendingSecret: spending.spendingSecret,
    spendingCounter: spending.spendingCounter,
    x25519PublicKey: deriveEnvelopePublicKey(x25519Secret),
    x25519Secret: toHex(x25519Secret),
    localVaultKey: toHex(deriveLabeled(normalized, LOCAL_VAULT_LABEL, 0)),
    membershipBlinding: toHex(deriveLabeled(normalized, MEMBERSHIP_BLINDING_LABEL, 0)),
  };
}
