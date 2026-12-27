/**
 * OCI access for the identity behaviors: authentication, a narrow
 * {@link IdentityApi} over the official SDK (so tests can pass a fake), the
 * tenancy's home region, and error helpers.
 *
 * @module
 */
import process from "node:process";
import * as common from "npm:oci-common@2.149.0";
import * as identity from "npm:oci-identity@2.149.0";

export type User = identity.models.User;
export type Group = identity.models.Group;
export type Policy = identity.models.Policy;
export type Compartment = identity.models.Compartment;
export type ApiKey = identity.models.ApiKey;
export type Membership = identity.models.UserGroupMembership;
export type CreateUserDetails = identity.models.CreateUserDetails;
export type UpdateUserDetails = identity.models.UpdateUserDetails;
export type CreateGroupDetails = identity.models.CreateGroupDetails;
export type UpdateGroupDetails = identity.models.UpdateGroupDetails;
export type CreatePolicyDetails = identity.models.CreatePolicyDetails;
export type UpdatePolicyDetails = identity.models.UpdatePolicyDetails;
export type CreateCompartmentDetails = identity.models.CreateCompartmentDetails;
export type UpdateCompartmentDetails = identity.models.UpdateCompartmentDetails;

/** The credential types a user may be allowed to have. */
export const CAPABILITIES = [
  "canUseConsolePassword",
  "canUseApiKeys",
  "canUseAuthTokens",
  "canUseSmtpCredentials",
  "canUseDbCredentials",
  "canUseCustomerSecretKeys",
  "canUseOAuth2ClientCredentials",
] as const;
export type Capabilities = Partial<
  Record<typeof CAPABILITIES[number], boolean>
>;

/** How a behavior authenticates. */
export const AUTH_TYPES = [
  "api_key",
  "security_token",
  "instance_principal",
  "resource_principal",
] as const;
export type AuthType = typeof AUTH_TYPES[number];

/** The credential arguments every identity behavior takes. */
export interface AuthArgs {
  auth?: AuthType;
  tenancyId?: string;
  userId?: string;
  fingerprint?: string;
  privateKey?: string;
  passphrase?: string;
  configFile?: string;
  profile?: string;
  region?: string;
}

/** A resource and the ETag that guards its next change. */
export interface Tagged<T> {
  item: T;
  etag?: string;
}

/**
 * The Identity calls the behaviors make, against the tenancy's home region
 * (the only one that accepts changes). Errors are the SDK's (`statusCode`,
 * `serviceCode`); see {@link errorText} and {@link isNotFound}. The `find`
 * calls return the live resources of that name: OCI treats names as unique
 * whatever their case, so there is at most one.
 */
export interface IdentityApi {
  readonly region: string;
  /** Waits between attempts in {@link settled}; tests make them 0. */
  readonly settleDelaysMs?: number[];
  /** Wait between looks at a compartment's deletion; tests make it 0. */
  readonly workPollMs?: number;
  /** Wait between tries of a new key in rotate; tests make it 0. */
  readonly keyPollMs?: number;
  /** Release the client; the behaviors call it when a method ends. */
  close?(): void;

  findUser(tenancyId: string, name: string): Promise<User | null>;
  /** The OCIDs of all the tenancy's live users. */
  listUserIds(tenancyId: string): Promise<string[]>;
  getUser(userId: string): Promise<Tagged<User>>;
  createUser(details: CreateUserDetails): Promise<User>;
  updateUser(
    userId: string,
    details: UpdateUserDetails,
    ifMatch?: string,
  ): Promise<void>;
  updateCapabilities(userId: string, want: Capabilities): Promise<void>;
  deleteUser(userId: string, ifMatch?: string): Promise<void>;

  listMemberships(
    tenancyId: string,
    by: { userId?: string; groupId?: string },
  ): Promise<Membership[]>;
  addMembership(userId: string, groupId: string): Promise<void>;
  removeMembership(id: string): Promise<void>;

  findGroup(tenancyId: string, name: string): Promise<Group | null>;
  getGroup(groupId: string): Promise<Tagged<Group>>;
  createGroup(details: CreateGroupDetails): Promise<Group>;
  updateGroup(
    groupId: string,
    details: UpdateGroupDetails,
    ifMatch?: string,
  ): Promise<void>;
  deleteGroup(groupId: string, ifMatch?: string): Promise<void>;

  findPolicy(compartmentId: string, name: string): Promise<Policy | null>;
  getPolicy(policyId: string): Promise<Tagged<Policy>>;
  createPolicy(details: CreatePolicyDetails): Promise<Policy>;
  updatePolicy(
    policyId: string,
    details: UpdatePolicyDetails,
    ifMatch?: string,
  ): Promise<void>;
  deletePolicy(policyId: string, ifMatch?: string): Promise<void>;

  /** The live compartment of that name directly below `parentId`. */
  findCompartment(parentId: string, name: string): Promise<Compartment | null>;
  getCompartment(compartmentId: string): Promise<Tagged<Compartment>>;
  createCompartment(details: CreateCompartmentDetails): Promise<Compartment>;
  updateCompartment(
    compartmentId: string,
    details: UpdateCompartmentDetails,
    ifMatch?: string,
  ): Promise<void>;
  /** Ask for the deletion; the work request it runs as tells the outcome. */
  deleteCompartment(compartmentId: string, ifMatch?: string): Promise<string>;
  getWork(workRequestId: string): Promise<{ status: string; errors: string[] }>;

  listApiKeys(userId: string): Promise<ApiKey[]>;
  uploadApiKey(userId: string, publicKeyPem: string): Promise<ApiKey>;
  deleteApiKey(userId: string, fingerprint: string): Promise<void>;
}

/** Attempts per call, the first included, for throttling and server errors. */
const RETRY_ATTEMPTS = 6;

/** Longest wait between attempts, in seconds. */
const MAX_RETRY_DELAY = 8;

/**
 * The SDK's retry rules (429, 5xx, network errors) with a short backoff that
 * gives up at once when `signal` aborts.
 */
export function retryConfiguration(
  signal: AbortSignal,
): common.RetryConfiguration {
  const defaults = common.OciSdkDefaultRetryConfiguration;
  return {
    retryCondition: (e) => !signal.aborted && defaults.retryCondition(e),
    terminationStrategy: {
      shouldTerminate: (c) =>
        signal.aborted || c.attemptCount >= RETRY_ATTEMPTS - 1,
    },
    delayStrategy: {
      delay: (c) =>
        Math.min(2 ** c.attemptCount, MAX_RETRY_DELAY) + Math.random(),
    },
  };
}

/**
 * Retry rules for a call that must not run twice: only a 429 is retried,
 * because a throttled request was refused before OCI acted on it. After a
 * 5xx or a lost connection the call may have taken effect, and repeating it
 * would fail as a duplicate or against its own ETag.
 *
 * The SDK asks `retryCondition` only about service errors; a network error
 * goes straight to `shouldTerminate`, which therefore stops unless the last
 * error was a 429.
 */
export function throttleRetryConfiguration(
  signal: AbortSignal,
): common.RetryConfiguration {
  let throttled = false;
  return {
    ...retryConfiguration(signal),
    retryCondition: (e) => {
      throttled = !signal.aborted && e.statusCode === 429;
      return throttled;
    },
    terminationStrategy: {
      shouldTerminate: (c) => {
        const stop = signal.aborted || !throttled ||
          c.attemptCount >= RETRY_ATTEMPTS - 1;
        throttled = false;
        return stop;
      },
    },
  };
}

const KEY_ARGS = [
  "tenancyId",
  "userId",
  "fingerprint",
  "privateKey",
  "passphrase",
] as const;

/** An authentication provider and the region it implies, if any. */
export interface Credentials {
  provider: common.AuthenticationDetailsProvider;
  region: string | null;
  tenancyId: string;
}

/** The region a provider carries, or null. */
function providerRegion(
  provider: { getRegion?: () => unknown },
): string | null {
  try {
    const region = provider.getRegion?.() as { regionId?: string } | undefined;
    return region?.regionId ?? null;
  } catch {
    return null;
  }
}

/** The tenancy a provider signs for. */
function tenancyOf(provider: unknown): string {
  const id = (provider as { getTenantId?: () => string }).getTenantId?.();
  if (!id) throw new Error("The OCI credentials name no tenancy.");
  return id;
}

/**
 * Build the credentials the arguments ask for.
 *
 * - Key arguments (tenancyId, userId, fingerprint, privateKey) → that API
 *   key. A key argument that is set but blank (a vault value that resolved
 *   to "") is an error, never a silent fallback to the host's config file.
 * - `auth: security_token` → the session of a config file profile
 *   (`oci session authenticate`).
 * - `auth: instance_principal` / `resource_principal` → the principal of
 *   the OCI instance or function running swamp.
 * - Otherwise → the API key of a config file profile.
 */
export async function credentialsFrom(g: AuthArgs): Promise<Credentials> {
  const explicit = KEY_ARGS.some((k) => g[k] !== undefined);
  const fromEnv = process.env.OCI_CLI_AUTH;
  // Explicit key arguments are an API key; OCI_CLI_AUTH only picks among
  // the ambient sources.
  const auth: AuthType = g.auth ??
    (!explicit && (AUTH_TYPES as readonly string[]).includes(fromEnv ?? "")
      ? fromEnv as AuthType
      : "api_key");
  if (explicit) {
    if (auth !== "api_key") {
      throw new Error(
        `Key arguments (tenancyId, userId, fingerprint, privateKey) are API key authentication; they cannot be used with auth "${auth}".`,
      );
    }
    if (g.configFile !== undefined || g.profile !== undefined) {
      throw new Error(
        "Set either the key arguments (tenancyId, userId, fingerprint, privateKey) or configFile/profile, not both.",
      );
    }
    const { tenancyId, userId, fingerprint, privateKey, passphrase } = g;
    if (
      !tenancyId?.trim() || !userId?.trim() || !fingerprint?.trim() ||
      !privateKey?.trim() || (passphrase !== undefined && !passphrase.trim())
    ) {
      throw new Error(
        "Key arguments are incomplete: set tenancyId, userId, fingerprint and privateKey to non-empty values (passphrase optional, but not empty), or set none of them to use the OCI config file.",
      );
    }
    // A key pasted into a single-line secret often arrives with literal \n.
    const pem = privateKey.includes("\n")
      ? privateKey
      : privateKey.replaceAll("\\n", "\n");
    return {
      provider: new common.SimpleAuthenticationDetailsProvider(
        tenancyId.trim(),
        userId.trim(),
        fingerprint.trim(),
        pem,
        passphrase ?? null,
      ),
      region: null,
      tenancyId: tenancyId.trim(),
    };
  }
  switch (auth) {
    case "instance_principal": {
      let provider: common.AuthenticationDetailsProvider & {
        getRegion(): common.Region;
      };
      try {
        provider = await new common
          .InstancePrincipalsAuthenticationDetailsProviderBuilder().build();
      } catch (e) {
        throw new Error(
          `Instance principal authentication failed (it works only on an OCI compute instance in a dynamic group): ${
            errorText(e)
          }`,
        );
      }
      return {
        provider,
        region: providerRegion(provider),
        tenancyId: tenancyOf(provider),
      };
    }
    case "resource_principal": {
      let provider: common.ResourcePrincipalAuthenticationDetailsProvider;
      try {
        provider = common.ResourcePrincipalAuthenticationDetailsProvider
          .builder();
      } catch (e) {
        throw new Error(
          `Resource principal authentication failed (it works only inside OCI services such as Functions): ${
            errorText(e)
          }`,
        );
      }
      return {
        provider,
        region: providerRegion(provider),
        tenancyId: tenancyOf(provider),
      };
    }
    case "security_token":
    case "api_key": {
      const build = () =>
        auth === "security_token"
          ? new common.SessionAuthDetailProvider(g.configFile, g.profile)
          : new common.ConfigFileAuthenticationDetailsProvider(
            g.configFile,
            g.profile,
          );
      let provider: common.AuthenticationDetailsProvider;
      try {
        provider = withLentRegion(g.region, build);
      } catch (e) {
        throw new Error(
          `Could not read the OCI config file ${
            g.configFile ?? "~/.oci/config"
          } (profile ${g.profile ?? "DEFAULT"}, auth ${auth}): ${errorText(e)}`,
        );
      }
      return {
        provider,
        region: providerRegion(
          provider as unknown as { getRegion?: () => unknown },
        ),
        tenancyId: tenancyOf(provider),
      };
    }
  }
}

/**
 * The SDK refuses a config profile without a region unless OCI_REGION is
 * set, so the `region` argument is lent to it for the construction, which
 * is synchronous: nothing else can see the variable meanwhile.
 */
function withLentRegion<T>(region: string | undefined, build: () => T): T {
  const r = region?.trim().toLowerCase();
  if (!r || process.env.OCI_REGION !== undefined) return build();
  process.env.OCI_REGION = r;
  try {
    return build();
  } finally {
    delete process.env.OCI_REGION;
  }
}

/**
 * Start `start` unless `signal` has aborted, and settle with it or reject as
 * soon as `signal` aborts, whichever comes first.
 */
export function abortable<T>(
  start: () => Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason);
  const p = start();
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
    p.then(
      (v) => {
        signal.removeEventListener("abort", onAbort);
        resolve(v);
      },
      (e) => {
        signal.removeEventListener("abort", onAbort);
        reject(e);
      },
    );
  });
}

/**
 * `o` without its null fields. OCI sends `null` for unset fields, which the
 * stored schemas (optional, not nullable) would refuse.
 */
export function withoutNulls<T extends object>(o: T): T {
  return Object.fromEntries(
    Object.entries(o).filter(([, v]) => v !== null && v !== undefined),
  ) as T;
}

/** An SDK date (typed Date, an ISO string on the wire) as an ISO string. */
export function iso(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (value instanceof Date) return value.toISOString();
  const d = new Date(String(value));
  return Number.isNaN(d.getTime()) ? String(value) : d.toISOString();
}

/** Client settings shared by every client this module makes. */
function newClient(credentials: Credentials, signal: AbortSignal) {
  return new identity.IdentityClient(
    { authenticationDetailsProvider: credentials.provider },
    {
      // The signal also goes to fetch, so an abandoned call is cancelled,
      // and to the retry rules, so it isn't retried either.
      httpOptions: { signal },
      retryConfiguration: retryConfiguration(signal),
      // The SDK's default circuit breaker keeps statistics on timers; one
      // method call gains nothing from it, so it is left out.
      circuitBreaker: { noCircuit: true } as unknown as common.CircuitBreaker,
    },
  );
}

/**
 * The tenancy's home region, asked of `region`. OCI accepts identity changes
 * only there, and other regions may lag behind it.
 */
export async function findHomeRegion(
  credentials: Credentials,
  region: string,
  signal: AbortSignal,
): Promise<string> {
  const client = newClient(credentials, signal);
  client.regionId = region;
  try {
    const r = await abortable(
      () =>
        client.listRegionSubscriptions({ tenancyId: credentials.tenancyId }),
      signal,
    );
    const home = r.items.find((s) => s.isHomeRegion)?.regionName;
    if (!home) throw new Error("no subscribed region is marked as home");
    return home;
  } catch (e) {
    throw new Error(
      `Could not find the tenancy's home region: ${
        errorText(e)
      }. Set homeRegion to skip the lookup.`,
    );
  } finally {
    client.close();
  }
}

/** The one live resource in `items` with that name, whatever its case. */
export function pickByName<T extends { name: string; lifecycleState: string }>(
  items: T[],
  name: string,
): T | null {
  return items.find((i) =>
    i.name.toLowerCase() === name.toLowerCase() &&
    String(i.lifecycleState) !== "DELETED" &&
    String(i.lifecycleState) !== "DELETING"
  ) ?? null;
}

/** The real SDK in the home region, authenticated with `credentials`. */
export function sdkApi(
  credentials: Credentials,
  homeRegion: string,
  signal: AbortSignal,
): IdentityApi {
  const client = newClient(credentials, signal);
  client.regionId = homeRegion;
  const run = <T>(p: () => Promise<T>) => abortable(p, signal);
  // Fresh per call: the throttle rules keep state between attempts.
  const once = () => ({
    retryConfiguration: throttleRetryConfiguration(signal),
  });
  /** Every item of a paged listing. */
  const all = <T>(
    list: (page?: string) => Promise<{ items: T[]; opcNextPage?: string }>,
  ) =>
    run(async () => {
      const items: T[] = [];
      let page: string | undefined;
      do {
        const r = await list(page);
        items.push(...r.items);
        page = r.opcNextPage || undefined;
      } while (page);
      return items;
    });
  return {
    region: homeRegion,
    close: () => client.close(),

    // The name filter is not relied on for exactness, only to keep it short.
    findUser: async (compartmentId, name) =>
      pickByName(
        await all((page) => client.listUsers({ compartmentId, name, page })),
        name,
      ),
    listUserIds: async (compartmentId) =>
      (await all((page) => client.listUsers({ compartmentId, page })))
        .filter((u) =>
          String(u.lifecycleState) !== "DELETED" &&
          String(u.lifecycleState) !== "DELETING"
        ).map((u) => u.id),
    getUser: (userId) =>
      run(async () => {
        const r = await client.getUser({ userId });
        return { item: r.user, etag: r.etag };
      }),
    createUser: (createUserDetails) =>
      run(async () =>
        (await client.createUser({ createUserDetails, ...once() })).user
      ),
    updateUser: (userId, updateUserDetails, ifMatch) =>
      run(async () => {
        await client.updateUser({
          userId,
          updateUserDetails,
          ifMatch,
          ...once(),
        });
      }),
    updateCapabilities: (userId, { canUseDbCredentials, ...rest }) =>
      run(async () => {
        await client.updateUserCapabilities({
          userId,
          updateUserCapabilitiesDetails: {
            ...rest,
            // OCI reads this one back as canUseDbCredentials.
            ...(canUseDbCredentials === undefined
              ? {}
              : { canUseDBCredentials: canUseDbCredentials }),
          },
        });
      }),
    deleteUser: (userId, ifMatch) =>
      run(async () => {
        await client.deleteUser({ userId, ifMatch, ...once() });
      }),

    listMemberships: async (compartmentId, by) =>
      (await all((page) =>
        client.listUserGroupMemberships({ compartmentId, ...by, page })
      )).filter((m) =>
        String(m.lifecycleState) !== "DELETED" &&
        String(m.lifecycleState) !== "DELETING"
      ),
    addMembership: (userId, groupId) =>
      run(async () => {
        await client.addUserToGroup({
          addUserToGroupDetails: { userId, groupId },
          ...once(),
        });
      }),
    removeMembership: (userGroupMembershipId) =>
      run(async () => {
        await client.removeUserFromGroup({ userGroupMembershipId, ...once() });
      }),

    findGroup: async (compartmentId, name) =>
      pickByName(
        await all((page) => client.listGroups({ compartmentId, name, page })),
        name,
      ),
    getGroup: (groupId) =>
      run(async () => {
        const r = await client.getGroup({ groupId });
        return { item: r.group, etag: r.etag };
      }),
    createGroup: (createGroupDetails) =>
      run(async () =>
        (await client.createGroup({ createGroupDetails, ...once() })).group
      ),
    updateGroup: (groupId, updateGroupDetails, ifMatch) =>
      run(async () => {
        await client.updateGroup({
          groupId,
          updateGroupDetails,
          ifMatch,
          ...once(),
        });
      }),
    deleteGroup: (groupId, ifMatch) =>
      run(async () => {
        await client.deleteGroup({ groupId, ifMatch, ...once() });
      }),

    findPolicy: async (compartmentId, name) =>
      pickByName(
        await all((page) => client.listPolicies({ compartmentId, name, page })),
        name,
      ),
    getPolicy: (policyId) =>
      run(async () => {
        const r = await client.getPolicy({ policyId });
        return { item: r.policy, etag: r.etag };
      }),
    createPolicy: (createPolicyDetails) =>
      run(async () =>
        (await client.createPolicy({ createPolicyDetails, ...once() })).policy
      ),
    updatePolicy: (policyId, updatePolicyDetails, ifMatch) =>
      run(async () => {
        await client.updatePolicy({
          policyId,
          updatePolicyDetails,
          ifMatch,
          ...once(),
        });
      }),
    deletePolicy: (policyId, ifMatch) =>
      run(async () => {
        await client.deletePolicy({ policyId, ifMatch, ...once() });
      }),

    findCompartment: async (compartmentId, name) =>
      pickByName(
        await all((page) =>
          client.listCompartments({ compartmentId, name, page })
        ),
        name,
      ),
    getCompartment: (compartmentId) =>
      run(async () => {
        const r = await client.getCompartment({ compartmentId });
        return { item: r.compartment, etag: r.etag };
      }),
    createCompartment: (createCompartmentDetails) =>
      run(async () =>
        (await client.createCompartment({
          createCompartmentDetails,
          ...once(),
        })).compartment
      ),
    updateCompartment: (compartmentId, updateCompartmentDetails, ifMatch) =>
      run(async () => {
        await client.updateCompartment({
          compartmentId,
          updateCompartmentDetails,
          ifMatch,
          ...once(),
        });
      }),
    deleteCompartment: (compartmentId, ifMatch) =>
      run(async () =>
        (await client.deleteCompartment({ compartmentId, ifMatch, ...once() }))
          .opcWorkRequestId
      ),
    getWork: (workRequestId) =>
      run(async () => {
        const { workRequest } = await client.getWorkRequest({ workRequestId });
        return {
          status: String(workRequest.status),
          errors: (workRequest.errors ?? []).map((e) => e.message),
        };
      }),

    listApiKeys: (userId) =>
      run(async () =>
        (await client.listApiKeys({ userId })).items.filter((k) =>
          String(k.lifecycleState) !== "DELETED" &&
          String(k.lifecycleState) !== "DELETING"
        )
      ),
    uploadApiKey: (userId, key) =>
      run(async () =>
        (await client.uploadApiKey({
          userId,
          createApiKeyDetails: { key },
          ...once(),
        })).apiKey
      ),
    deleteApiKey: (userId, fingerprint) =>
      run(async () => {
        await client.deleteApiKey({ userId, fingerprint, ...once() });
      }),
  };
}

/**
 * Run a call that names a resource made moments ago. OCI can answer 404 for
 * a new user or group for a few seconds, so a 404 is tried again, for up to
 * about 15 seconds in all. The call must be one a 404 proves did nothing.
 */
export async function settled<T>(
  api: IdentityApi,
  call: () => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  for (const ms of api.settleDelaysMs ?? [1000, 2000, 4000, 8000]) {
    try {
      return await call();
    } catch (e) {
      if (statusOf(e) !== 404) throw e;
    }
    await abortableSleep(ms, signal);
  }
  return await call();
}

/** An OCI error as `<status> <code>: <message>`, or the plain message. */
export function errorText(e: unknown): string {
  if (e && typeof e === "object") {
    const err = e as {
      statusCode?: number;
      serviceCode?: string;
      message?: string;
      opcRequestId?: string;
    };
    if (err.serviceCode) {
      const id = err.opcRequestId
        ? ` (opc-request-id ${err.opcRequestId})`
        : "";
      return `${err.statusCode ?? ""} ${err.serviceCode}: ${
        err.message ?? ""
      }${id}`.trim();
    }
    if (err.message) return err.message;
  }
  return String(e);
}

/** The HTTP status of an SDK error, if any. */
export function statusOf(e: unknown): number | undefined {
  return e && typeof e === "object"
    ? (e as { statusCode?: number }).statusCode
    : undefined;
}

/** The OCI error code of an SDK error, if any. */
export function codeOf(e: unknown): string | undefined {
  return e && typeof e === "object"
    ? (e as { serviceCode?: string }).serviceCode
    : undefined;
}

/**
 * True for a 404 that says the thing is absent. OCI also answers 404
 * `NotAuthorizedOrNotFound` when a policy hides the resource; that is not
 * evidence of absence, so it is not counted.
 */
export function isNotFound(e: unknown): boolean {
  return statusOf(e) === 404 && codeOf(e) !== "NotAuthorizedOrNotFound";
}

export function abortableSleep(
  ms: number,
  signal?: AbortSignal,
): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const t = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(t);
      reject(signal!.reason);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}
