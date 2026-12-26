/**
 * Tests of the user behavior against the in-memory fake.
 *
 * @module
 */
import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.19";
import { behavior as user } from "./user.ts";
import { behavior as group } from "./group.ts";
import { behavior as policy } from "./policy.ts";
import { FakeApi, FakeOciError, run } from "./_lib/fake_api_test_util.ts";
import { API_KEYS_ONLY, G, groupId, P, U } from "./_lib/fixtures_test_util.ts";

Deno.test("user create sets capabilities and groups, waiting out the lag", async () => {
  const api = new FakeApi();
  api.lag = 2;
  const id = await groupId(api);
  const { state } = await run(user, api, "create", U([id]));
  assertEquals(state.status, "present");
  assertEquals(state.capabilities, API_KEYS_ONLY);
  assertEquals(state.groupIds, [id]);
  assertEquals(state.drift, []);
  // Only what differs is sent.
  const sent = api.ops("updateCapabilities").at(-1)!.args[1] as object;
  assert(!("canUseApiKeys" in sent));
  assertEquals(api.closed, 2);
});

Deno.test("user create adopts an existing user unchanged and shows drift", async () => {
  const api = new FakeApi();
  const id = await groupId(api);
  await run(user, api, "create", { userName: "SVC", description: "Old" });
  const { state } = await run(user, api, "create", U([id]));
  assertEquals(api.users.size, 1);
  assertEquals(api.ops("updateCapabilities").length, 0);
  assertEquals(api.memberships.size, 0);
  const drift = state.drift as string[];
  for (
    const d of [
      "description",
      "email",
      "groupIds",
      "capabilities.canUseConsolePassword",
    ]
  ) assert(drift.includes(d), d);
});

Deno.test("user create says how to finish when access could not be set", async () => {
  const api = new FakeApi();
  const id = await groupId(api);
  api.failNext.set("addMembership", new FakeOciError(403, "NotAllowed"));
  const err = await assertRejects(() => run(user, api, "create", U([id])));
  assertStringIncludes((err as Error).message, "Run update to finish");
  const { state } = await run(user, api, "update", U([id]));
  assertEquals(state.drift, []);
});

Deno.test("user update leaves groups that are not desired, and only when groupIds is set", async () => {
  const api = new FakeApi();
  const [a, b] = [await groupId(api, "a"), await groupId(api, "b")];
  await run(user, api, "create", U([a]));
  const unmanaged = await run(user, api, "update", {
    ...U([]),
    groupIds: undefined,
  });
  assertEquals(unmanaged.state.groupIds, [a]);
  const moved = await run(user, api, "update", U([b]));
  assertEquals(moved.state.groupIds, [b]);
  const none = await run(user, api, "update", U([]));
  assertEquals(none.state.groupIds, []);
});

Deno.test("user update leaves old groups before it allows or joins anything", async () => {
  const api = new FakeApi();
  const [a, b] = [await groupId(api, "a"), await groupId(api, "b")];
  await run(user, api, "create", { ...U([a]), capabilities: undefined });
  api.calls.length = 0;
  await run(user, api, "update", U([b]));
  assertEquals(
    api.calls.map((c) => c.op).filter((op) =>
      ["removeMembership", "updateCapabilities", "addMembership"].includes(op)
    ),
    ["removeMembership", "updateCapabilities", "addMembership"],
  );
});

Deno.test("user delete needs the name, and leaves groups first", async () => {
  const api = new FakeApi();
  const id = await groupId(api);
  await run(user, api, "create", U([id]));
  await assertRejects(
    () => run(user, api, "delete", U([id]), { confirm: "other" }),
    Error,
    'exactly "svc"',
  );
  assertEquals(api.users.size, 1);
  const { state } = await run(user, api, "delete", U([id]), {
    confirm: "svc",
  });
  assertEquals(state.status, "deleted");
  assertEquals(api.users.size, 0);
  assertEquals(api.memberships.size, 0);
  await run(user, api, "delete", U([id]), { confirm: "svc" });
});

Deno.test("sync records not_found, but a denied lookup is an error", async () => {
  const api = new FakeApi();
  assertEquals(
    (await run(user, api, "sync", U([]))).state.status,
    "not_found",
  );
  assertEquals((await run(group, api, "sync", G)).state.status, "not_found");
  assertEquals((await run(policy, api, "sync", P)).state.status, "not_found");
  const denied = new FakeOciError(404, "NotAuthorizedOrNotFound");
  for (
    const [b, op, g] of [
      [user, "findUser", U([])],
      [group, "findGroup", G],
      [policy, "findPolicy", P],
    ] as const
  ) {
    api.failNext.set(op, denied);
    await assertRejects(() => run(b, api, "create", g), Error, "failed: 404");
  }
  assertEquals(api.users.size + api.groups.size + api.policies.size, 0);
});

Deno.test("schemas refuse wrong OCIDs and names", () => {
  const ok = (
    b: { globalArguments: { safeParse: (v: unknown) => { success: boolean } } },
    v: unknown,
  ) => b.globalArguments.safeParse(v).success;
  assert(ok(user, U(["ocid1.group.oc1..a"])));
  assert(!ok(user, U(["ocid1.user.oc1..a"])));
  assert(!ok(group, { groupName: "has space" }));
  assert(!ok(policy, { ...P, statements: [] }));
});
