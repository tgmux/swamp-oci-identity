/**
 * Desired settings the tests share.
 *
 * @module
 */
import { behavior as group } from "../group.ts";
import { type FakeApi, run } from "./fake_api_test_util.ts";

export const G = { groupName: "store", description: "Datastore" };
export const P = {
  policyName: "store",
  description: "Datastore",
  statements: ["Allow group store to read buckets in tenancy"],
};
export const API_KEYS_ONLY = {
  canUseConsolePassword: false,
  canUseApiKeys: true,
  canUseAuthTokens: false,
  canUseSmtpCredentials: false,
  canUseDbCredentials: false,
  canUseCustomerSecretKeys: false,
  canUseOAuth2ClientCredentials: false,
};

export async function groupId(api: FakeApi, name = "store") {
  const r = await run(group, api, "create", { ...G, groupName: name });
  return r.state.id as string;
}
export const U = (groupIds: string[]) => ({
  userName: "svc",
  description: "Service",
  email: "svc@example.com",
  capabilities: API_KEYS_ONLY,
  groupIds,
});
