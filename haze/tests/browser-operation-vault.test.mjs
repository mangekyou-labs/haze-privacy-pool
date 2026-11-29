import assert from "node:assert/strict";
import test from "node:test";
import { createBrowserOperationVault, createMemoryIndexedDb } from "../sdk/typescript/src/browser-operation-vault.ts";

const SIGNATURE = `0x${"ab".repeat(65)}`;
const BINDING = {
  chainId: 43113,
  applicationId: `0x${"00".repeat(30)}0a11`,
  pool: "0x00BEB0A5D709d0F093952fD374Dbbf3d0d21d550",
  wallet: "0x1111111111111111111111111111111111111111",
};

test("opening a vault drops note secrets that older versions stored on operations", async () => {
  const database = createMemoryIndexedDb();
  const legacy = await createBrowserOperationVault({ database, signature: SIGNATURE, binding: BINDING });
  await legacy.create({
    id: "0x01",
    kind: "deposit",
    note: { value: 1_000_000, secret: "0x07", blinding: "0x09", leafIndex: 0 },
    transaction: { action: 1, commitment: "0xc0", nullifier: "0xd0" },
  });
  assert.ok("note" in (await legacy.get("0x01")));

  const reopened = await createBrowserOperationVault({ database, signature: SIGNATURE, binding: BINDING });
  const operation = await reopened.get("0x01");
  assert.equal("note" in operation, false);
  assert.deepEqual(operation.transaction, { action: 1, commitment: "0xc0", nullifier: "0xd0" });
  assert.equal(operation.state, "proving");

  // The stripped copy is what is persisted, not only what is returned.
  const again = await createBrowserOperationVault({ database, signature: SIGNATURE, binding: BINDING });
  assert.equal(JSON.stringify(await again.list()).includes("secret"), false);
});
