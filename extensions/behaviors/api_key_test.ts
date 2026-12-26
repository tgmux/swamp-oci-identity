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
import { behavior as user } from "./user.ts";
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

const live = (api: FakeApi, userId: string) =>
  (api.keys.get(userId) ?? []).map((k) => k.fingerprint);
const pubOf = (secret: Record<string, unknown>) =>
  fingerprintOf(
    createPublicKey(secret.privateKey as string)
      .export({ type: "spki", format: "pem" }) as string,
  );

Deno.test("rotate then retire replaces the key, with both live in between", async () => {
  const { api, g, store } = await setup();
  const old = (await run(behavior, api, "create", g, {}, store)).state
    .fingerprint as string;
  const { state } = await run(behavior, api, "rotate", g, {}, store);
  assert(state.fingerprint !== old);
  assertEquals(state.previousFingerprint, old);
  assertEquals(live(api, g.targetUserId), [old, state.fingerprint as string]);
  assertEquals(pubOf(store.get("key")!), state.fingerprint);
  assert(!store.has("next"));
  // sync and create keep the old key in mind.
  for (const m of ["sync", "create"]) {
    const r = await run(behavior, api, m, g, {}, store);
    assertEquals(r.state.previousFingerprint, old);
  }
  await assertRejects(
    () => run(behavior, api, "rotate", g, {}, store),
    Error,
    "Run retire first",
  );
  await assertRejects(
    () =>
      run(behavior, api, "delete", g, { confirm: state.fingerprint }, store),
    Error,
    "Run retire first",
  );
  await assertRejects(
    () =>
      run(behavior, api, "retire", g, { confirm: state.fingerprint }, store),
    Error,
    "Not deleted",
  );
  const done = await run(behavior, api, "retire", g, { confirm: old }, store);
  assertEquals(done.state.previousFingerprint, undefined);
  assertEquals(done.state.fingerprint, state.fingerprint);
  assertEquals(live(api, g.targetUserId), [state.fingerprint as string]);
});

Deno.test("a rotate whose upload failed leaves the current key alone and resumes", async () => {
  for (const arrived of [false, true]) {
    const { api, g, store } = await setup();
    const old = (await run(behavior, api, "create", g, {}, store)).state
      .fingerprint as string;
    const upload = api.uploadApiKey.bind(api);
    api.uploadApiKey = async (u, pem) => {
      if (arrived) await upload(u, pem);
      throw new Error("socket closed");
    };
    await assertRejects(
      () => run(behavior, api, "rotate", g, {}, store),
      Error,
      "socket closed",
    );
    assertEquals(store.get("key")!.fingerprint, old);
    assertEquals(store.get("status")!.fingerprint, old);
    const next = store.get("next")!.fingerprint;
    api.uploadApiKey = upload;
    if (arrived) {
      await assertRejects(
        () => run(behavior, api, "delete", g, { confirm: old }, store),
        Error,
        "Run rotate again",
      );
    }
    const { state } = await run(behavior, api, "rotate", g, {}, store);
    assertEquals(state.fingerprint, next);
    assertEquals(live(api, g.targetUserId), [old, next as string]);
    assertEquals(pubOf(store.get("key")!), next);
  }
});

Deno.test("rotate refuses without a live key, a free slot or its own pair", async () => {
  const { api, g, store } = await setup();
  await assertRejects(
    () => run(behavior, api, "rotate", g, {}, store),
    Error,
    "Run create",
  );
  await run(behavior, api, "create", g, {}, store);
  await api.uploadApiKey(g.targetUserId, newPublicKey());
  await api.uploadApiKey(g.targetUserId, newPublicKey());
  await assertRejects(
    () => run(behavior, api, "rotate", g, {}, store),
    Error,
    "Delete one first",
  );
  assert(!store.has("next"));
  await assertRejects(
    () => run(behavior, api, "rotate", { ...g, publicKey: newPublicKey() }, {}),
    Error,
    "makes its own key pair",
  );
});

Deno.test("retire keeps the old key while swamp signs with it or the new one is missing", async () => {
  const { api, g, store } = await setup();
  const old = (await run(behavior, api, "create", g, {}, store)).state
    .fingerprint as string;
  const { state } = await run(behavior, api, "rotate", g, {}, store);
  await assertRejects(
    () =>
      run(behavior, api, "retire", g, { confirm: old }, store, {
        signedWith: old,
      }),
    Error,
    "signing its own calls",
  );
  await api.deleteApiKey(g.targetUserId, state.fingerprint as string);
  await assertRejects(
    () => run(behavior, api, "retire", g, { confirm: old }, store),
    Error,
    "left without one",
  );
  assertEquals(live(api, g.targetUserId), [old]);
});

Deno.test("a key can be deleted after its user, whose id stays on record", async () => {
  const { api, store: users } = await setup();
  const u = { userName: "gone", description: "d" };
  const made = await run(user, api, "create", u, {}, users);
  const g = { targetUserId: made.state.id as string };
  const store: Store = new Map();
  const { state } = await run(behavior, api, "create", g, {}, store);
  await run(user, api, "delete", u, { confirm: "gone" }, users);
  await run(user, api, "sync", u, {}, users);
  assertEquals(users.get("user")!.status, "not_found");
  assertEquals(users.get("user")!.id, g.targetUserId);

  const seen = await run(behavior, api, "sync", g, {}, new Map(store));
  assertEquals(seen.state.status, "not_found");
  const r = await run(behavior, api, "delete", g, {
    confirm: state.fingerprint,
  }, store);
  assertEquals(r.state.status, "deleted");
  assert(!store.has("key"));
});

Deno.test("a denied key listing is never taken for a deleted user", async () => {
  const denied = () => new FakeOciError(404, "NotAuthorizedOrNotFound");
  const { api, g, store } = await setup();
  const confirm = (await run(behavior, api, "create", g, {}, store)).state
    .fingerprint;
  const del = (c = {}) =>
    run(behavior, api, "delete", g, { confirm }, store, c);
  // The user is still listed.
  api.failNext.set("listApiKeys", denied());
  await assertRejects(() => del(), Error, "Listing the API keys");
  // The user is not listed, but neither may users be listed.
  api.users.clear();
  api.failNext.set("listUserIds", denied());
  await assertRejects(() => del(), Error, "Listing the API keys");
  // Credentials of another tenancy, where the user never was.
  await assertRejects(
    () => del({ tenancyId: "ocid1.tenancy.oc1..other" }),
    Error,
    "Listing the API keys",
  );
  assert(store.has("key"));
  assertEquals((await del()).state.status, "deleted");
});

Deno.test("rotate switches only once OCI has accepted the new key for good", async () => {
  const { api, g, store } = await setup();
  const old = (await run(behavior, api, "create", g, {}, store)).state
    .fingerprint;
  await assertRejects(
    () =>
      run(behavior, api, "rotate", g, {}, store, {
        accepts: () => Promise.resolve(false),
      }),
    Error,
    "run rotate again later",
  );
  assertEquals(store.get("key")!.fingerprint, old);
  assertEquals(store.get("status")!.fingerprint, old);
  // Accepted, forgotten, then accepted to stay.
  const answers = [false, true, true, false, ...Array(7).fill(true)];
  const { state } = await run(behavior, api, "rotate", g, {}, store, {
    accepts: ({ privateKey }) => {
      assertStringIncludes(privateKey, "BEGIN PRIVATE KEY");
      return Promise.resolve(answers.shift()!);
    },
  });
  assertEquals(answers, []);
  assertEquals(state.previousFingerprint, old);
  assertEquals(api.ops("uploadApiKey").length, 2);
});

Deno.test("a deleted key never comes back through a rotate that was cut off at its end", async () => {
  const { api, g, store } = await setup();
  await run(behavior, api, "create", g, {}, store);
  // The last step, removing the staged pair, does not happen.
  const remove = store.delete.bind(store);
  store.delete = () => {
    throw new Error("cut off");
  };
  await assertRejects(
    () => run(behavior, api, "rotate", g, {}, store),
    Error,
    "cut off",
  );
  store.delete = remove;
  const { previousFingerprint, fingerprint } = store.get("status")!;
  assertEquals(store.get("next")!.fingerprint, fingerprint);
  await run(
    behavior,
    api,
    "retire",
    g,
    { confirm: previousFingerprint },
    store,
  );
  await run(behavior, api, "delete", g, { confirm: fingerprint }, store);
  assert(!store.has("next"));
  await run(behavior, api, "create", g, {}, store);
  const { state } = await run(behavior, api, "rotate", g, {}, store);
  assert(state.fingerprint !== fingerprint);
  assert(
    !api.keys.get(g.targetUserId)!.some((k) => k.fingerprint === fingerprint),
  );
});
