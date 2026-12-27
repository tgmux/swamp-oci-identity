/**
 * An in-memory {@link IdentityApi} for tests, with ETags, OCI's delete rules
 * and a delay before new resources are visible, and a runner for methods.
 *
 * @module
 */
import { createModelTestContext } from "jsr:@swamp-club/swamp-testing@0.20261223.98";
import type { Connection } from "./common.ts";
import {
  type ApiKey,
  type Capabilities,
  type Compartment,
  type Group,
  type IdentityApi,
  type Membership,
  pickByName,
  type Policy,
  type User,
} from "./oci.ts";
import { createHash, createPublicKey } from "node:crypto";

export const TENANCY = "ocid1.tenancy.oc1..test";

/** An error shaped like the SDK's OciError. */
export class FakeOciError extends Error {
  constructor(
    readonly statusCode: number,
    readonly serviceCode: string,
    message = serviceCode,
  ) {
    super(message);
  }
}

type Stored<T> = T & { etag: string };

/** The fake service. Inspect `calls`; set `failNext` to inject an error. */
export class FakeApi implements IdentityApi {
  readonly region = "us-chicago-1";
  readonly settleDelaysMs = [0, 0, 0];
  readonly keyPollMs = 0;
  readonly workPollMs = 0;
  readonly users = new Map<string, Stored<User>>();
  readonly groups = new Map<string, Stored<Group>>();
  readonly policies = new Map<string, Stored<Policy>>();
  readonly compartments = new Map<string, Stored<Compartment>>();
  /** Why the next compartment deletion fails, once it has been accepted. */
  workErrors: string[] = [];
  /** How many looks at a work request are answered with a 404 first. */
  workLag = 0;
  private work = new Map<string, { id: string; looks: number }>();
  readonly memberships = new Map<string, Membership>();
  readonly keys = new Map<string, ApiKey[]>();
  readonly calls: { op: string; args: unknown[] }[] = [];
  /** op → error thrown by the next call of op. */
  readonly failNext = new Map<string, Error>();
  /** How many 404s a new user gives before it is visible. */
  lag = 0;
  closed = 0;
  private hidden = new Map<string, number>();
  private n = 0;

  private tick(op: string, ...args: unknown[]) {
    this.calls.push({ op, args });
    const err = this.failNext.get(op);
    if (err) {
      this.failNext.delete(op);
      throw err;
    }
  }
  ops(op: string) {
    return this.calls.filter((c) => c.op === op);
  }
  private get<T>(map: Map<string, T>, id: string): T {
    const left = this.hidden.get(id) ?? 0;
    if (left > 0) this.hidden.set(id, left - 1);
    const v = map.get(id);
    if (!v || left > 0) throw new FakeOciError(404, "NotAuthorizedOrNotFound");
    return v;
  }
  private match(v: { etag: string }, ifMatch?: string) {
    if (ifMatch !== undefined && ifMatch !== v.etag) {
      throw new FakeOciError(412, "NoEtagMatch");
    }
    v.etag = `etag-${++this.n}`;
  }
  private make<T extends { name: string; compartmentId: string }>(
    kind: string,
    map: Map<string, Stored<T>>,
    // deno-lint-ignore no-explicit-any
    d: any,
  ): T {
    const id = `ocid1.${kind}.oc1..${++this.n}`;
    for (const v of map.values()) {
      if (v.name === d.name && v.compartmentId === d.compartmentId) {
        throw new FakeOciError(409, `${kind}AlreadyExists`);
      }
    }
    const item = {
      ...d,
      id,
      lifecycleState: "ACTIVE",
      timeCreated: new Date("2026-12-25T00:00:00Z"),
      freeformTags: d.freeformTags ?? {},
      // Like OCI: unset fields come back as null, not absent.
      inactiveStatus: null,
      etag: `etag-${++this.n}`,
    };
    map.set(id, item);
    return structuredClone(item);
  }

  // deno-lint-ignore require-await
  async findCompartment(parentId: string, name: string) {
    this.tick("findCompartment", parentId, name);
    return pickByName(
      [...this.compartments.values()].filter((c) =>
        c.compartmentId === parentId
      ),
      name,
    );
  }
  // deno-lint-ignore require-await
  async getCompartment(id: string) {
    this.tick("getCompartment", id);
    const item = structuredClone(this.get(this.compartments, id));
    return { item, etag: item.etag };
  }
  // deno-lint-ignore require-await
  async createCompartment(
    d: Parameters<IdentityApi["createCompartment"]>[0],
  ) {
    this.tick("createCompartment", d);
    const c = this.make("compartment", this.compartments, d) as Compartment;
    this.hidden.set(c.id, this.lag);
    return c;
  }
  // deno-lint-ignore require-await
  async updateCompartment(
    id: string,
    d: Partial<Compartment>,
    ifMatch?: string,
  ) {
    this.tick("updateCompartment", id, d);
    const c = this.get(this.compartments, id);
    this.match(c, ifMatch);
    Object.assign(c, d);
  }
  // deno-lint-ignore require-await
  async deleteCompartment(id: string, ifMatch?: string) {
    this.tick("deleteCompartment", id);
    this.match(this.get(this.compartments, id), ifMatch);
    const work = `work-${++this.n}`;
    this.work.set(work, { id, looks: 0 });
    return work;
  }
  // deno-lint-ignore require-await
  async getWork(workId: string) {
    this.tick("getWork", workId);
    if (this.workLag-- > 0) {
      throw new FakeOciError(404, "NotAuthorizedOrNotFound");
    }
    const w = this.work.get(workId)!;
    if (w.looks++ === 0) return { status: "IN_PROGRESS", errors: [] };
    if (this.workErrors.length) {
      return { status: "FAILED", errors: this.workErrors };
    }
    (this.compartments.get(w.id) as { lifecycleState: string })
      .lifecycleState = "DELETED";
    return { status: "SUCCEEDED", errors: [] };
  }

  close() {
    this.closed++;
  }
  // deno-lint-ignore require-await
  async findUser(_t: string, name: string) {
    this.tick("findUser", name);
    return pickByName([...this.users.values()], name);
  }
  // deno-lint-ignore require-await
  async listUserIds(tenancyId: string) {
    this.tick("listUserIds", tenancyId);
    return [...this.users.keys()];
  }
  // deno-lint-ignore require-await
  async getUser(id: string) {
    this.tick("getUser", id);
    const item = structuredClone(this.get(this.users, id));
    return { item, etag: item.etag };
  }
  // deno-lint-ignore require-await
  async createUser(d: Parameters<IdentityApi["createUser"]>[0]) {
    this.tick("createUser", d);
    const user = this.make("user", this.users, {
      email: null,
      ...d,
      isMfaActivated: false,
      capabilities: {
        canUseConsolePassword: true,
        canUseApiKeys: true,
        canUseAuthTokens: true,
        canUseSmtpCredentials: true,
        canUseDbCredentials: true,
        canUseCustomerSecretKeys: true,
        canUseOAuth2ClientCredentials: true,
      },
    }) as User;
    this.hidden.set(user.id, this.lag);
    return user;
  }
  // deno-lint-ignore require-await
  async updateUser(id: string, d: Partial<User>, ifMatch?: string) {
    this.tick("updateUser", id, d);
    const u = this.get(this.users, id);
    this.match(u, ifMatch);
    Object.assign(u, d);
  }
  // deno-lint-ignore require-await
  async updateCapabilities(id: string, want: Capabilities) {
    this.tick("updateCapabilities", id, want);
    const u = this.get(this.users, id);
    this.match(u);
    u.capabilities = { ...u.capabilities, ...want };
  }
  // deno-lint-ignore require-await
  async deleteUser(id: string, ifMatch?: string) {
    this.tick("deleteUser", id);
    this.match(this.get(this.users, id), ifMatch);
    if ([...this.memberships.values()].some((m) => m.userId === id)) {
      throw new FakeOciError(409, "IncorrectState", "user is in a group");
    }
    // As seen live: the user's ETag is held against its keys too.
    if (ifMatch !== undefined && this.keys.get(id)?.length) {
      throw new FakeOciError(400, "IdcsConversionError");
    }
    this.users.delete(id);
  }
  // deno-lint-ignore require-await
  async listMemberships(_t: string, by: { userId?: string; groupId?: string }) {
    this.tick("listMemberships", by);
    return [...this.memberships.values()].filter((m) =>
      (!by.userId || m.userId === by.userId) &&
      (!by.groupId || m.groupId === by.groupId)
    );
  }
  // deno-lint-ignore require-await
  async addMembership(userId: string, groupId: string) {
    this.tick("addMembership", userId, groupId);
    this.get(this.users, userId);
    this.get(this.groups, groupId);
    const id = `ocid1.groupmembership.oc1..${++this.n}`;
    this.memberships.set(
      id,
      { id, userId, groupId, lifecycleState: "ACTIVE" } as Membership,
    );
  }
  // deno-lint-ignore require-await
  async removeMembership(id: string) {
    this.tick("removeMembership", id);
    this.memberships.delete(id);
  }
  // deno-lint-ignore require-await
  async findGroup(_t: string, name: string) {
    this.tick("findGroup", name);
    return pickByName([...this.groups.values()], name);
  }
  // deno-lint-ignore require-await
  async getGroup(id: string) {
    this.tick("getGroup", id);
    const item = structuredClone(this.get(this.groups, id));
    return { item, etag: item.etag };
  }
  // deno-lint-ignore require-await
  async createGroup(d: Parameters<IdentityApi["createGroup"]>[0]) {
    this.tick("createGroup", d);
    return this.make("group", this.groups, d) as Group;
  }
  // deno-lint-ignore require-await
  async updateGroup(id: string, d: Partial<Group>, ifMatch?: string) {
    this.tick("updateGroup", id, d);
    const g = this.get(this.groups, id);
    this.match(g, ifMatch);
    Object.assign(g, d);
  }
  // deno-lint-ignore require-await
  async deleteGroup(id: string, ifMatch?: string) {
    this.tick("deleteGroup", id);
    this.match(this.get(this.groups, id), ifMatch);
    this.groups.delete(id);
  }
  // deno-lint-ignore require-await
  async findPolicy(compartmentId: string, name: string) {
    this.tick("findPolicy", compartmentId, name);
    return pickByName(
      [...this.policies.values()].filter((p) =>
        p.compartmentId === compartmentId
      ),
      name,
    );
  }
  // deno-lint-ignore require-await
  async getPolicy(id: string) {
    this.tick("getPolicy", id);
    const item = structuredClone(this.get(this.policies, id));
    return { item, etag: item.etag };
  }
  // deno-lint-ignore require-await
  async createPolicy(d: Parameters<IdentityApi["createPolicy"]>[0]) {
    this.tick("createPolicy", d);
    return this.make("policy", this.policies, d) as Policy;
  }
  // deno-lint-ignore require-await
  async updatePolicy(id: string, d: Partial<Policy>, ifMatch?: string) {
    this.tick("updatePolicy", id, d);
    const p = this.get(this.policies, id);
    this.match(p, ifMatch);
    Object.assign(p, d);
  }
  // deno-lint-ignore require-await
  async deletePolicy(id: string, ifMatch?: string) {
    this.tick("deletePolicy", id);
    this.match(this.get(this.policies, id), ifMatch);
    this.policies.delete(id);
  }
  // deno-lint-ignore require-await
  async listApiKeys(userId: string) {
    this.tick("listApiKeys", userId);
    this.get(this.users, userId);
    return [...this.keys.get(userId) ?? []];
  }
  // deno-lint-ignore require-await
  async uploadApiKey(userId: string, pem: string) {
    this.tick("uploadApiKey", userId, pem);
    this.get(this.users, userId);
    const der = createPublicKey(pem).export({ type: "spki", format: "der" });
    const key = {
      userId,
      fingerprint: createHash("md5").update(der).digest("hex").match(/../g)!
        .join(":"),
      lifecycleState: "ACTIVE",
      timeCreated: new Date("2026-12-25T00:00:00Z"),
    } as unknown as ApiKey;
    this.keys.set(userId, [...this.keys.get(userId) ?? [], key]);
    return key;
  }
  // deno-lint-ignore require-await
  async deleteApiKey(userId: string, fingerprint: string) {
    this.tick("deleteApiKey", userId, fingerprint);
    this.keys.set(
      userId,
      (this.keys.get(userId) ?? []).filter((k) =>
        k.fingerprint !== fingerprint
      ),
    );
  }
}

interface Behavior {
  globalArguments: { parse: (v: unknown) => unknown };
  resources: Record<string, { schema: { parse: (v: unknown) => unknown } }>;
  methods: Record<
    string,
    { arguments: { parse: (v: unknown) => unknown }; execute: unknown }
  >;
}

/** Data stored by the runs of one behavior, by instance name. */
export type Store = Map<string, Record<string, unknown>>;

/**
 * Run a method as swamp would: arguments parsed by their schemas, every
 * write checked against its own, and stored data carried over in `store`.
 */
export async function run(
  behavior: unknown,
  api: FakeApi,
  method: string,
  globalArgs: Record<string, unknown>,
  args: Record<string, unknown> = {},
  store: Store = new Map(),
  connection: Partial<Connection> = {},
) {
  const b = behavior as Behavior;
  const t = createModelTestContext({
    globalArgs: b.globalArguments.parse(globalArgs) as Record<string, unknown>,
    methodName: method,
  });
  const conn: Connection = {
    api,
    tenancyId: TENANCY,
    accepts: () => Promise.resolve(true),
    ...connection,
  };
  const written: { spec: string; data: Record<string, unknown> }[] = [];
  const context = {
    ...t.context,
    readResource: (name: string) => Promise.resolve(store.get(name) ?? null),
    deleteResource: (name: string) => {
      store.delete(name);
      return Promise.resolve();
    },
    writeResource: (
      spec: string,
      name: string,
      data: Record<string, unknown>,
    ) => {
      const parsed = b.resources[spec].schema.parse(data) as Record<
        string,
        unknown
      >;
      store.set(name, parsed);
      written.push({ spec, data: parsed });
      // Like swamp, which puts vault references into the object it is given.
      if ("privateKey" in data) data.privateKey = "${{ vault.get(...) }}";
      return Promise.resolve({ name });
    },
  };
  const m = b.methods[method];
  await (m.execute as (a: unknown, c: unknown) => Promise<unknown>)(
    { ...m.arguments.parse(args) as object, _conn: conn },
    context,
  );
  return { state: written.at(-1)!.data, written, store };
}
