import assert from "node:assert/strict";
import test from "node:test";
import { createBrowserOperationVault, createMemoryIndexedDb, deriveBrowserVaultKey } from "../sdk/typescript/src/browser-operation-vault.ts";

const binding = { chainId: 43113, applicationId: `0x${"aa".repeat(32)}`, pool: `0x${"11".repeat(20)}`, wallet: `0x${"22".repeat(20)}` };
const signature = `0x${"33".repeat(65)}`;

test("wallet signature derivation is stable and bound to wallet, app, pool, and chain", async () => {
  const a = await deriveBrowserVaultKey(signature, binding);
  const b = await deriveBrowserVaultKey(signature, binding);
  assert.deepEqual([...a], [...b]);
  assert.notDeepEqual([...a], [...await deriveBrowserVaultKey(signature, { ...binding, wallet: `0x${"44".repeat(20)}` })]);
});

test("encrypted IndexedDB operation state recovers after a browser restart", async () => {
  const database = createMemoryIndexedDb();
  const first = await createBrowserOperationVault({ database, signature, binding });
  await first.create({ id: "op-1", kind: "withdrawal", transaction: { to: binding.pool, data: "0x1234", commitment: `0x${"55".repeat(32)}` } });
  await first.transition("op-1", "ready_to_submit");
  await first.transition("op-1", "submitted", { transactionHash: `0x${"77".repeat(32)}` });
  const stored = await database.get(first.storageKey);
  assert.equal(new TextDecoder().decode(stored).includes("55555555"), false);

  const restarted = await createBrowserOperationVault({ database, signature, binding });
  assert.deepEqual(await restarted.get("op-1"), {
    id: "op-1", kind: "withdrawal", state: "submitted",
    transaction: { to: binding.pool, data: "0x1234", commitment: `0x${"55".repeat(32)}`, transactionHash: `0x${"77".repeat(32)}` },
  });
});

test("operation states follow proving to terminal transitions and persist before broadcast", async () => {
  const database = createMemoryIndexedDb();
  const vault = await createBrowserOperationVault({ database, signature, binding });
  await vault.create({ id: "op-2", kind: "deposit", transaction: { to: binding.pool, data: "0x" } });
  assert.equal((await vault.get("op-2")).state, "proving");
  await assert.rejects(() => vault.transition("op-2", "submitted"), /INVALID_STATE/);
  await vault.transition("op-2", "ready_to_submit");
  let broadcastObservedPersisted = false;
  await vault.markSubmittedBeforeBroadcast("op-2", { transactionHash: `0x${"88".repeat(32)}` }, async () => {
    broadcastObservedPersisted = (await vault.get("op-2")).state === "submitted";
  });
  assert.equal(broadcastObservedPersisted, true);
  await vault.transition("op-2", "pending_finality");
  await vault.transition("op-2", "confirmed");
  await assert.rejects(() => vault.transition("op-2", "failed"), /INVALID_STATE/);
});

test("vault.wipe requires strictly WIPE confirmation and deletes storage key", async () => {
  const database = createMemoryIndexedDb();
  const vault = await createBrowserOperationVault({ database, signature, binding });
  await vault.create({ id: "op-wipe", kind: "deposit", transaction: { to: binding.pool, data: "0x" } });
  assert.equal((await vault.list()).length, 1);
  assert.ok(await database.get(vault.storageKey));

  // Rejects invalid confirmation
  await assert.rejects(() => vault.wipe("wipe"), /INVALID_CONFIRMATION/);
  await assert.rejects(() => vault.wipe(""), /INVALID_CONFIRMATION/);

  // Succeeds with exact "WIPE"
  await vault.wipe("WIPE");
  assert.equal((await vault.list()).length, 0);
  assert.equal(await database.get(vault.storageKey), undefined);
});

test("vault.delete removes a single operation", async () => {
  const database = createMemoryIndexedDb();
  const vault = await createBrowserOperationVault({ database, signature, binding });
  await vault.create({ id: "op-del-1", kind: "deposit", transaction: { to: binding.pool, data: "0x" } });
  await vault.create({ id: "op-del-2", kind: "withdrawal", transaction: { to: binding.pool, data: "0x" } });
  assert.equal((await vault.list()).length, 2);

  const deleted = await vault.delete("op-del-1");
  assert.equal(deleted, true);
  assert.equal((await vault.list()).length, 1);
  assert.equal(await vault.get("op-del-1"), undefined);
  assert.ok(await vault.get("op-del-2"));
});

test("vault keeps rich transaction metadata through finality", async () => {
  const database = createMemoryIndexedDb();
  const vault = await createBrowserOperationVault({ database, signature, binding });
  await vault.create({
    id: "op-meta",
    kind: "migration",
    transaction: {
      to: binding.pool,
      target: binding.pool,
      action: 3,
      workflowGroupId: "wf-123",
      migrationStep: "b002_withdraw",
      emergencyRequestState: {
        salt: "0x" + "aa".repeat(32),
        requestId: "0x" + "bb".repeat(32),
        requestedAtBlock: 100,
        eligibleAtBlock: 200,
      },
    },
  });

  await vault.transition("op-meta", "ready_to_submit");
  await vault.transition("op-meta", "submitted", { hash: "0x" + "99".repeat(32) });

  await vault.transition("op-meta", "pending_finality", {
    finalityProvenance: {
      inclusionBlock: 100,
      confirmationCount: 6,
      canonicalBlockHash: "0x" + "cc".repeat(32),
      verifiedAtBlock: 105,
    },
  });

  await vault.transition("op-meta", "confirmed", {
    finalityProvenance: {
      inclusionBlock: 100,
      confirmationCount: 12,
      canonicalBlockHash: "0x" + "cc".repeat(32),
      verifiedAtBlock: 111,
    },
  });

  const consumed = await vault.get("op-meta");
  assert.equal(consumed.state, "confirmed");
  assert.equal(consumed.transaction.workflowGroupId, "wf-123");
  assert.equal(consumed.transaction.migrationStep, "b002_withdraw");
  assert.equal(consumed.transaction.finalityProvenance.confirmationCount, 12);
  assert.equal(consumed.transaction.emergencyRequestState.requestId, "0x" + "bb".repeat(32));
});

test("opening a vault drops note secrets that older versions stored on operations", async () => {
  const database = createMemoryIndexedDb();
  const legacy = await createBrowserOperationVault({ database, signature, binding });
  await legacy.create({
    id: "0x01",
    kind: "deposit",
    note: { value: 1_000_000, secret: "0x07", blinding: "0x09", leafIndex: 0 },
    transaction: { action: 1, commitment: "0xc0", nullifier: "0xd0" },
  });
  assert.ok("note" in (await legacy.get("0x01")));

  const reopened = await createBrowserOperationVault({ database, signature, binding });
  const operation = await reopened.get("0x01");
  assert.equal("note" in operation, false);
  assert.deepEqual(operation.transaction, { action: 1, commitment: "0xc0", nullifier: "0xd0" });
  assert.equal(operation.state, "proving");

  // The stripped copy is what is persisted, not only what is returned.
  const again = await createBrowserOperationVault({ database, signature, binding });
  assert.equal(JSON.stringify(await again.list()).includes("secret"), false);
});
