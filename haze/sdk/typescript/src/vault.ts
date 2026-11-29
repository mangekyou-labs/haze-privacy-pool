import { SdkError } from "./errors.ts";
import { encryptionKeyHash, notePublicKey } from "./note.ts";
import { deriveShieldedAccount, type ShieldedAccount, type ShieldedAccountRequest } from "./prover.ts";

export type VaultAccount = ShieldedAccount & {
  notePublicKey: string;
  encryptionKeyHash: string;
};

export function deriveVaultAccount(
  request: ShieldedAccountRequest & { recoveryAdapter?: string },
): VaultAccount {
  if (request.recoveryAdapter === "smart-wallet") {
    throw new SdkError("RECOVERY_UNSUPPORTED");
  }
  const account = deriveShieldedAccount(request);
  return {
    ...account,
    notePublicKey: notePublicKey(account.spendingSecret),
    encryptionKeyHash: encryptionKeyHash(account.x25519PublicKey),
  };
}
