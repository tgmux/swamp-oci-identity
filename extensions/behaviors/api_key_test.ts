/**
 * Tests of the API key behavior against the in-memory fake.
 *
 * @module
 */
import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.19";
import { createPublicKey, generateKeyPairSync } from "node:crypto";
import { behavior, fingerprintOf } from "./api_key.ts";
import {
  FakeApi,
  FakeOciError,
  run,
  type Store,
} from "./_lib/fake_api_test_util.ts";

async function setup() {
  const api = new FakeApi();
  const u = await api.createUser({
    compartmentId: "t",
    name: "svc",
    description: "d",
  });
  return { api, g: { targetUserId: u.id }, store: new Map() as Store };
}
const newPublicKey = () =>
  generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey
    .export({ type: "spki", format: "pem" }) as string;

Deno.test("create registers a pair whose private key matches, and marks it sensitive", async () => {
  const { api, g, store } = await setup();
  const { state } = await run(behavior, api, "create", g, {}, store);
  assertEquals(state.status, "present");
  const secret = store.get("key")!;
  const derived = createPublicKey(secret.privateKey as string)
    .export({ type: "spki", format: "pem" }) as string;
  assertEquals(fingerprintOf(derived), state.fingerprint);
  assertEquals(
    api.keys.get(g.targetUserId)!.map((k) => k.fingerprint),
    [state.fingerprint],
  );
  assert(!JSON.stringify(store.get("status")).includes("PRIVATE"));
  assertEquals(
    behavior.resources.key.schema.shape.privateKey.meta()?.sensitive,
    true,
  );
});

Deno.test("create is idempotent, also after an upload whose answer was lost", async () => {
  const { api, g, store } = await setup();
  await run(behavior, api, "create", g, {}, store);
  await run(behavior, api, "create", g, {}, store);
  assertEquals(api.ops("uploadApiKey").length, 1);

  const second = await setup();
  const upload = second.api.uploadApiKey.bind(second.api);
  second.api.uploadApiKey = async (u, pem) => {
    await upload(u, pem);
    throw new Error("socket closed");
  };
  await assertRejects(
    () => run(behavior, second.api, "create", second.g, {}, second.store),
    Error,
    "socket closed",
  );
  assertEquals(second.store.get("status")!.status, "pending");
  second.api.uploadApiKey = upload;
  const r = await run(
    behavior,
    second.api,
    "create",
    second.g,
    {},
    second.store,
  );
  assertEquals(r.state.status, "present");
  assertEquals(second.api.keys.get(second.g.targetUserId)!.length, 1);
  assertEquals(second.store.get("key")!.fingerprint, r.state.fingerprint);
});

Deno.test("create refuses a fourth key before making one", async () => {
  const { api, g, store } = await setup();
  for (let i = 0; i < 3; i++) {
    await api.uploadApiKey(g.targetUserId, newPublicKey());
  }
  await assertRejects(
    () => run(behavior, api, "create", g, {}, store),
    Error,
    "Delete one first",
  );
  assertEquals(store.size, 0);
});

Deno.test("a given public key is registered and no secret is stored", async () => {
  const { api, g, store } = await setup();
  const publicKey = newPublicKey();
  const { state } = await run(
    behavior,
    api,
    "create",
    { ...g, publicKey },
    {},
    store,
  );
  assertEquals(state.fingerprint, fingerprintOf(publicKey));
  assert(!store.has("key"));
  const bad = await assertRejects(() =>
    run(behavior, api, "create", { ...g, publicKey: "nope" })
  );
  assertStringIncludes((bad as Error).message, "not an RSA public key");
});

Deno.test("delete needs the fingerprint and touches no other key", async () => {
  const { api, g, store } = await setup();
  const other = await api.uploadApiKey(g.targetUserId, newPublicKey());
  const { state } = await run(behavior, api, "create", g, {}, store);
  await assertRejects(
    () =>
      run(behavior, api, "delete", g, { confirm: other.fingerprint }, store),
    Error,
    "Not deleted",
  );
  const r = await run(
    behavior,
    api,
    "delete",
    g,
    { confirm: state.fingerprint },
    store,
  );
  assertEquals(r.state.status, "deleted");
  assertEquals(r.state.otherFingerprints, [other.fingerprint]);
  assertEquals(api.keys.get(g.targetUserId), [other]);
  assert(!store.has("key"));
});

Deno.test("a stored key of another user is not taken for this one's", async () => {
  const { api, g, store } = await setup();
  await run(behavior, api, "create", g, {}, store);
  const u = await api.createUser({
    compartmentId: "t",
    name: "svc2",
    description: "d",
  });
  await assertRejects(
    () =>
      run(behavior, api, "delete", { targetUserId: u.id }, {
        confirm: String(store.get("status")!.fingerprint),
      }, store),
    Error,
    "no key for that user",
  );
});

Deno.test("sync notices a key removed elsewhere; create then replaces it", async () => {
  const { api, g, store } = await setup();
  await run(behavior, api, "create", g, {}, store);
  api.keys.clear();
  const gone = await run(behavior, api, "sync", g, {}, store);
  assertEquals(gone.state.status, "not_found");
  const again = await run(behavior, api, "create", g, {}, store);
  assert(again.state.fingerprint !== gone.state.fingerprint);
  api.failNext.set("listApiKeys", new FakeOciError(500, "InternalError"));
  await assertRejects(() => run(behavior, api, "sync", g, {}, store));
});
