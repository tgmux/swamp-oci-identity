/**
 * Tests of the group behavior against the in-memory fake.
 *
 * @module
 */
import { assertEquals, assertRejects } from "jsr:@std/assert@1.0.19";
import { behavior as user } from "./user.ts";
import { behavior as group } from "./group.ts";
import { FakeApi, run } from "./_lib/fake_api_test_util.ts";
import { G, groupId, U } from "./_lib/fixtures_test_util.ts";

Deno.test("group delete refuses while it has users", async () => {
  const api = new FakeApi();
  const id = await groupId(api);
  await run(user, api, "create", U([id]));
  await assertRejects(
    () => run(group, api, "delete", G, { confirm: "store" }),
    Error,
    "still has 1 user",
  );
  await run(user, api, "delete", U([id]), { confirm: "svc" });
  const r = await run(group, api, "delete", G, { confirm: "store" });
  assertEquals(r.state.status, "deleted");
  assertEquals(api.groups.size, 0);
});

Deno.test("group update sends only what differs", async () => {
  const api = new FakeApi();
  await groupId(api);
  await run(group, api, "update", G);
  assertEquals(api.ops("updateGroup").length, 0);
  const r = await run(group, api, "update", { ...G, description: "New" });
  assertEquals(api.ops("updateGroup")[0].args[1], { description: "New" });
  assertEquals(r.state.drift, []);
});
