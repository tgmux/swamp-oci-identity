/**
 * Tests of the compartment behavior against the in-memory fake.
 *
 * @module
 */
import { assertEquals, assertRejects } from "jsr:@std/assert@1.0.19";
import { behavior as compartment } from "./compartment.ts";
import {
  FakeApi,
  FakeOciError,
  run,
  type Store,
  TENANCY,
} from "./_lib/fake_api_test_util.ts";

const C = { compartmentName: "shop", description: "The shop" };
const PARENT = "ocid1.compartment.oc1..prod";

Deno.test("a compartment is found by name below its own parent only", async () => {
  const api = new FakeApi();
  const root = await run(compartment, api, "create", C);
  assertEquals(root.state.parentId, TENANCY);
  const inside = { ...C, parentId: PARENT };
  assertEquals(
    (await run(compartment, api, "sync", inside)).state.status,
    "not_found",
  );
  const child = await run(compartment, api, "create", inside);
  assertEquals(child.state.parentId, PARENT);
  assertEquals(child.state.id === root.state.id, false);
});

Deno.test("create waits until OCI knows it, and adopts it the next time", async () => {
  const api = new FakeApi();
  api.lag = 2;
  const { state } = await run(compartment, api, "create", C);
  assertEquals([state.status, state.drift], ["present", []]);
  const again = await run(compartment, api, "create", {
    ...C,
    description: "New",
  });
  assertEquals([again.state.id, again.state.drift], [state.id, [
    "description",
  ]]);
  assertEquals(api.ops("createCompartment").length, 1);
  assertEquals(api.ops("updateCompartment").length, 0);
});

Deno.test("create needs a description; update sends only what differs", async () => {
  const api = new FakeApi();
  await assertRejects(
    () => run(compartment, api, "create", { compartmentName: "shop" }),
    Error,
    "Set description",
  );
  await assertRejects(
    () => run(compartment, api, "update", C),
    Error,
    "run create first",
  );
  await run(compartment, api, "create", C);
  const r = await run(compartment, api, "update", {
    ...C,
    freeformTags: { a: "b" },
  });
  assertEquals(api.ops("updateCompartment")[0].args[1], {
    freeformTags: { a: "b" },
  });
  assertEquals(r.state.drift, []);
});

Deno.test("delete needs the name, waits for the outcome and keeps the id", async () => {
  const api = new FakeApi();
  const store: Store = new Map();
  const { state } = await run(compartment, api, "create", C, {}, store);
  await assertRejects(
    () => run(compartment, api, "delete", C, { confirm: "x" }, store),
    Error,
    "Not deleted",
  );
  const r = await run(
    compartment,
    api,
    "delete",
    C,
    { confirm: "shop" },
    store,
  );
  assertEquals([r.state.status, r.state.id], ["deleted", state.id]);
  assertEquals(api.ops("getWork").length, 2);
  const later = await run(compartment, api, "sync", C, {}, store);
  assertEquals([later.state.status, later.state.id], ["not_found", state.id]);
  const other = await run(
    compartment,
    api,
    "sync",
    { ...C, parentId: PARENT },
    {},
    store,
  );
  assertEquals(other.state.id, undefined);
});

Deno.test("a deletion OCI gives up on is an error, and nothing is recorded", async () => {
  const api = new FakeApi();
  const store: Store = new Map();
  await run(compartment, api, "create", C, {}, store);
  api.workErrors = ["Compartment is not empty"];
  await assertRejects(
    () => run(compartment, api, "delete", C, { confirm: "shop" }, store),
    Error,
    "Compartment is not empty",
  );
  assertEquals(store.get("compartment")!.status, "present");
});

Deno.test("a parent that cannot be read is an error, not absence", async () => {
  const api = new FakeApi();
  api.failNext.set(
    "findCompartment",
    new FakeOciError(404, "NotAuthorizedOrNotFound"),
  );
  await assertRejects(
    () => run(compartment, api, "sync", C),
    Error,
    "NotAuthorizedOrNotFound",
  );
});

Deno.test("a deletion OCI does not know yet is looked at again", async () => {
  const api = new FakeApi();
  await run(compartment, api, "create", C);
  api.workLag = 2;
  const { state } = await run(compartment, api, "delete", C, {
    confirm: "shop",
  });
  assertEquals(state.status, "deleted");
});
