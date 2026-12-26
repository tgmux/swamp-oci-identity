/**
 * Tests of the policy behavior against the in-memory fake.
 *
 * @module
 */
import { assertEquals, assertRejects } from "jsr:@std/assert@1.0.19";
import { behavior as policy } from "./policy.ts";
import { FakeApi, run, TENANCY } from "./_lib/fake_api_test_util.ts";
import { P } from "./_lib/fixtures_test_util.ts";

Deno.test("policy defaults to the tenancy root and is found per compartment", async () => {
  const api = new FakeApi();
  const { state } = await run(policy, api, "create", P);
  assertEquals(state.compartmentId, TENANCY);
  const other = await run(policy, api, "sync", {
    ...P,
    compartmentId: "ocid1.compartment.oc1..x",
  });
  assertEquals(other.state.status, "not_found");
});

Deno.test("policy sync names the added and missing statements; update replaces them", async () => {
  const api = new FakeApi();
  await run(policy, api, "create", P);
  const live = [...api.policies.values()][0];
  const extra = "Allow group store to manage all-resources in tenancy";
  live.statements = [extra];
  const { state } = await run(policy, api, "sync", P);
  assertEquals(state.drift, ["statements"]);
  assertEquals(state.extraStatements, [extra]);
  assertEquals(state.missingStatements, P.statements);
  const fixed = await run(policy, api, "update", P);
  assertEquals(fixed.state.statements, P.statements);
  assertEquals(fixed.state.drift, []);
});

Deno.test("policy delete needs the name", async () => {
  const api = new FakeApi();
  await run(policy, api, "create", P);
  await assertRejects(
    () => run(policy, api, "delete", P, { confirm: "" }),
    Error,
    "Not deleted",
  );
  await run(policy, api, "delete", P, { confirm: "store" });
  assertEquals(api.policies.size, 0);
});
