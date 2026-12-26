/**
 * An API signing key of an OCI IAM user. `create` makes the key pair here
 * and keeps the private key in the vault, or registers a public key made
 * elsewhere, so that no private key passes through swamp.
 *
 * @module
 */
import { Buffer } from "node:buffer";
import { createHash, createPublicKey, generateKeyPair } from "node:crypto";
import { promisify } from "node:util";
import { z } from "npm:zod@4";
import {
  AuthArgsShape,
  closeClientsAfter,
  connect,
  type Connection,
  credentialArgsCheck,
  type Ctx,
  type Injected,
  requireConfirm,
} from "./_lib/common.ts";
import {
  abortableSleep,
  type ApiKey,
  errorText,
  isNotFound,
  iso,
  settled,
  statusOf,
  withoutNulls,
} from "./_lib/oci.ts";

/**
 * Tries of a new key in a row that must succeed. Seen live: the first success
 * after 140 seconds, then refusals in between for minutes more.
 */
const ACCEPTED_IN_A_ROW = 7;

/** How many times rotate tries a new key, by default 10 seconds apart. */
const KEY_TRIES = 60;

/** OCI's limit on API keys per user. */
const MAX_KEYS = 3;

const GlobalArgsSchema = z.object({
  ...AuthArgsShape,
  targetUserId: z.string().regex(
    /^ocid1\.user\.[a-z0-9-]+\.\S*$/,
    "Must be a user OCID (ocid1.user...)",
  ).describe(
    "OCID of the user the key is for (userId is the user making the calls).",
  ),
  publicKey: z.string().optional().describe(
    "An RSA public key (PEM) to register. Leave out to have create make a key pair and store the private key in the vault.",
  ),
});
type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

const KeyStateSchema = z.object({
  targetUserId: z.string(),
  tenancyId: z.string(),
  region: z.string().describe("The tenancy's home region."),
  status: z.enum(["pending", "present", "not_found", "deleted"]).describe(
    "pending: an upload was started and its outcome is not known.",
  ),
  fingerprint: z.string().optional(),
  lifecycleState: z.string().optional(),
  timeCreated: z.string().optional(),
  previousFingerprint: z.string().optional().describe(
    "The key that rotate replaced, while it is still registered. retire removes it.",
  ),
  otherFingerprints: z.array(z.string()).describe(
    "The user's other live API keys.",
  ),
  syncedAt: z.string(),
});
type KeyState = z.infer<typeof KeyStateSchema>;

const SecretSchema = z.object({
  targetUserId: z.string(),
  fingerprint: z.string(),
  privateKey: z.string().meta({ sensitive: true }).describe(
    "The private key (PKCS#8 PEM), kept in the vault.",
  ),
  createdAt: z.string(),
});
type Secret = z.infer<typeof SecretSchema>;

const NoArgs = z.object({});
const DeleteArgs = z.object({
  confirm: z.string().describe(
    "The key's fingerprint, to confirm. Whatever signs with the key stops working.",
  ),
});
const RetireArgs = z.object({
  confirm: z.string().describe(
    "The old key's fingerprint (previousFingerprint), to confirm. Whatever still signs with it stops working.",
  ),
});
type Args = Record<string, never> & Injected;

/** A public key's fingerprint as OCI shows it: the MD5 of its DER form. */
export function fingerprintOf(publicKeyPem: string): string {
  let der: Buffer;
  try {
    const key = createPublicKey(publicKeyPem);
    if (key.asymmetricKeyType !== "rsa") {
      throw new Error(`it is ${key.asymmetricKeyType}`);
    }
    der = Buffer.from(key.export({ type: "spki", format: "der" }));
  } catch (e) {
    throw new Error(`publicKey is not an RSA public key: ${errorText(e)}`);
  }
  return createHash("md5").update(der).digest("hex").match(/../g)!.join(":");
}

async function newKeyPair() {
  return await promisify(generateKeyPair)("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

/** The user's keys; a user OCI does not know yet is awaited. */
async function liveKeys(
  g: GlobalArgs,
  conn: Connection,
  signal?: AbortSignal,
): Promise<ApiKey[]> {
  try {
    return await settled(
      conn.api,
      () => conn.api.listApiKeys(g.targetUserId),
      signal,
    );
  } catch (e) {
    throw new Error(
      `Listing the API keys of ${g.targetUserId} failed: ${errorText(e)}`,
    );
  }
}

/** The stored status, unless targetUserId was changed since. */
async function storedStatus(
  context: Ctx<GlobalArgs>,
): Promise<KeyState | undefined> {
  const stored = await context.readResource?.("status") as KeyState | null;
  return stored?.targetUserId === context.globalArgs.targetUserId
    ? stored
    : undefined;
}

/**
 * The user's keys, or null if the user is gone. OCI answers 404 alike for a
 * missing user and a denied call, so gone means that this behavior has known
 * the user in this tenancy and that the list of all users lacks it.
 */
async function keysUnlessGone(
  context: Ctx<GlobalArgs>,
  conn: Connection,
  stored: KeyState | undefined,
): Promise<ApiKey[] | null> {
  const g = context.globalArgs;
  try {
    return await conn.api.listApiKeys(g.targetUserId);
  } catch (e) {
    let gone = false;
    if (statusOf(e) === 404 && stored?.tenancyId === conn.tenancyId) {
      try {
        const ids = await conn.api.listUserIds(conn.tenancyId);
        gone = !ids.includes(g.targetUserId);
      } catch {
        // The first error is the one to report.
      }
    }
    if (!gone) {
      throw new Error(
        `Listing the API keys of ${g.targetUserId} failed: ${errorText(e)}`,
      );
    }
    context.logger?.warning("User {id} is gone, and its API keys with it", {
      id: g.targetUserId,
    });
    return null;
  }
}

/** The pair a rotation has made but not finished with, if there is one. */
async function unfinishedPair(
  context: Ctx<GlobalArgs>,
  own: string | undefined,
): Promise<Secret | undefined> {
  let next: Secret | null | undefined;
  try {
    next = await context.readResource?.("next") as Secret | null;
  } catch (e) {
    // Its vault entry was removed, so the pair is of no use any more.
    if ((e as { code?: unknown })?.code !== "secret_not_found") throw e;
  }
  return next && next.targetUserId === context.globalArgs.targetUserId &&
      next.fingerprint !== own
    ? next
    : undefined;
}

function refuseFullUser(keys: ApiKey[]): void {
  if (keys.length >= MAX_KEYS) {
    throw new Error(
      `The user already has ${keys.length} API keys, OCI's limit: ${
        keys.map((k) => k.fingerprint).join(", ")
      }. Delete one first.`,
    );
  }
}

/** Register a public key; a 404 is awaited, as the user may be new. */
async function register(
  context: Ctx<GlobalArgs>,
  conn: Connection,
  publicKey: string,
  fingerprint: string,
): Promise<ApiKey> {
  context.logger?.info("Registering API key {fingerprint}", { fingerprint });
  try {
    const key = await settled(
      conn.api,
      () => conn.api.uploadApiKey(context.globalArgs.targetUserId, publicKey),
      context.signal,
    );
    return { ...key, fingerprint };
  } catch (e) {
    throw new Error(
      `Registering API key ${fingerprint} failed: ${errorText(e)}`,
    );
  }
}

/** Wait until OCI accepts a key that was just registered: it takes minutes. */
async function accepted(
  context: Ctx<GlobalArgs>,
  conn: Connection,
  { fingerprint, privateKey }: Secret,
): Promise<void> {
  const userId = context.globalArgs.targetUserId;
  context.logger?.info("Waiting for OCI to accept API key {fingerprint}", {
    fingerprint,
  });
  let inARow = 0;
  for (let i = 0; i < KEY_TRIES; i++) {
    if (i) await abortableSleep(conn.api.keyPollMs ?? 10_000, context.signal);
    let ok: boolean | undefined;
    try {
      ok = await conn.accepts?.({ userId, fingerprint, privateKey });
    } catch (e) {
      throw new Error(
        `Trying the new API key ${fingerprint} failed: ${
          errorText(e)
        }. The current key is still in place; run rotate again.`,
      );
    }
    inARow = ok ? inARow + 1 : 0;
    if (inARow >= ACCEPTED_IN_A_ROW) return;
  }
  throw new Error(
    `OCI does not accept the new API key ${fingerprint} yet. The current key is still in place; run rotate again later.`,
  );
}

/** Remove a key from the user, unless it signs these very calls. */
async function unregister(
  context: Ctx<GlobalArgs>,
  conn: Connection,
  fingerprint: string,
): Promise<void> {
  if (conn.signedWith === fingerprint) {
    throw new Error(
      `Not deleted: swamp is signing its own calls with API key ${fingerprint}. Give this behavior other credentials first.`,
    );
  }
  context.logger?.info("Deleting API key {fingerprint}", { fingerprint });
  try {
    await conn.api.deleteApiKey(context.globalArgs.targetUserId, fingerprint);
  } catch (e) {
    if (!isNotFound(e)) {
      throw new Error(
        `Deleting API key ${fingerprint} failed: ${errorText(e)}`,
      );
    }
  }
}

const has = (keys: ApiKey[], fingerprint?: string) =>
  fingerprint !== undefined && keys.some((k) => k.fingerprint === fingerprint);

/** The fingerprint this behavior manages, if it has one yet. */
function ownFingerprint(
  g: GlobalArgs,
  stored: KeyState | undefined,
): string | undefined {
  if (g.publicKey !== undefined) return fingerprintOf(g.publicKey);
  return stored &&
      (stored.status === "present" || stored.status === "pending" ||
        stored.status === "not_found")
    ? stored.fingerprint
    : undefined;
}

function stateOf(
  g: GlobalArgs,
  conn: Connection,
  keys: ApiKey[],
  status: KeyState["status"],
  fingerprint?: string,
  previous?: string,
): KeyState {
  const live = keys.find((k) => k.fingerprint === fingerprint);
  return withoutNulls({
    targetUserId: g.targetUserId,
    tenancyId: conn.tenancyId,
    region: conn.api.region,
    status,
    fingerprint,
    lifecycleState: live ? String(live.lifecycleState) : undefined,
    timeCreated: iso(live?.timeCreated),
    previousFingerprint: has(keys, previous) ? previous : undefined,
    otherFingerprints: keys.map((k) => k.fingerprint)
      .filter((f): f is string => !!f && f !== fingerprint).sort(),
    syncedAt: new Date().toISOString(),
  });
}

function write(context: Ctx<GlobalArgs>, state: KeyState) {
  context.logger?.info("Recorded API key {fingerprint}: {status}", {
    fingerprint: state.fingerprint ?? "(none)",
    status: state.status,
  });
  return context.writeResource("status", "status", state);
}

/** IAM API key behavior. */
export const behavior = {
  type: "@dodgy-cloud/oci-identity/api-key",
  version: "2026.12.26.1",
  globalArguments: GlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.12.26.1",
      description: "No change to the global arguments",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    status: {
      description: "The key's live state; holds no secret",
      schema: KeyStateSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    key: {
      description:
        "The current key pair (key), and during a rotation the one to come (next), with the private key in the vault",
      schema: SecretSchema,
      lifetime: "infinite",
      garbageCollection: 2,
    },
  },
  checks: { "credential-arguments": credentialArgsCheck },
  methods: {
    create: {
      description:
        "Make a key pair (or take publicKey) and register it with the user; does nothing while this behavior's key is live",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        // The user may have been made moments ago.
        const keys = await liveKeys(g, conn, context.signal);
        const stored = await storedStatus(context);
        const own = ownFingerprint(g, stored);
        if (own && has(keys, own)) {
          context.logger?.info("API key {fingerprint} is already registered", {
            fingerprint: own,
          });
          return {
            dataHandles: [
              await write(
                context,
                stateOf(
                  g,
                  conn,
                  keys,
                  "present",
                  own,
                  stored?.previousFingerprint,
                ),
              ),
            ],
          };
        }
        refuseFullUser(keys);
        const dataHandles = [];
        let publicKey = g.publicKey;
        let fingerprint: string;
        if (publicKey === undefined) {
          const pair = await newKeyPair();
          publicKey = pair.publicKey;
          fingerprint = fingerprintOf(publicKey);
          // Stored before the upload: a registered key whose private half
          // was lost would be useless, an unregistered one is harmless.
          dataHandles.push(
            await context.writeResource("key", "key", {
              targetUserId: g.targetUserId,
              fingerprint,
              privateKey: pair.privateKey,
              createdAt: new Date().toISOString(),
            }),
          );
        } else {
          fingerprint = fingerprintOf(publicKey);
        }
        // Remembered before the upload too, so that after a lost answer the
        // next create finds the key instead of adding another.
        await write(
          context,
          stateOf(
            g,
            conn,
            keys,
            "pending",
            fingerprint,
            stored?.previousFingerprint,
          ),
        );
        const key = await register(context, conn, publicKey, fingerprint);
        dataHandles.push(
          await write(
            context,
            stateOf(
              g,
              conn,
              [...keys, key],
              "present",
              fingerprint,
              stored?.previousFingerprint,
            ),
          ),
        );
        return { dataHandles };
      },
    },
    rotate: {
      description:
        "Make and register a new key pair, wait until OCI accepts it (minutes), then put it in the current one's place in the key data. The old key keeps working until retire; if interrupted, run it again",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        if (g.publicKey !== undefined) {
          throw new Error(
            "rotate makes its own key pair. To replace a publicKey, register the new one with a second api-key behavior, then delete this one's.",
          );
        }
        const conn = await connect(context, args._conn);
        let keys = await liveKeys(g, conn, context.signal);
        const stored = await storedStatus(context);
        const own = ownFingerprint(g, stored);
        if (!own || !has(keys, own)) {
          throw new Error("There is no live key to rotate. Run create.");
        }
        const previous = stored?.previousFingerprint;
        if (has(keys, previous)) {
          throw new Error(
            `The last rotation is not finished: the old key ${previous} is still registered. Run retire first.`,
          );
        }
        // Kept apart from the current key until OCI has accepted it: the
        // vault holds one private key per record, and overwriting the one in
        // use would lose it if the upload then failed.
        let next = await unfinishedPair(context, own);
        if (!has(keys, next?.fingerprint)) {
          refuseFullUser(keys);
          if (!next) {
            const pair = await newKeyPair();
            next = {
              targetUserId: g.targetUserId,
              fingerprint: fingerprintOf(pair.publicKey),
              privateKey: pair.privateKey,
              createdAt: new Date().toISOString(),
            };
            // A copy: swamp puts a vault reference into the object it is given.
            await context.writeResource("key", "next", { ...next });
          }
          const publicKey = createPublicKey(next.privateKey)
            .export({ type: "spki", format: "pem" }) as string;
          keys = [
            ...keys,
            await register(context, conn, publicKey, next.fingerprint),
          ];
        }
        await accepted(context, conn, next!);
        const dataHandles = [
          await context.writeResource("key", "key", { ...next! }),
          await write(
            context,
            stateOf(g, conn, keys, "present", next!.fingerprint, own),
          ),
        ];
        await context.deleteResource?.("next");
        return { dataHandles };
      },
    },
    retire: {
      description:
        "Remove the key that rotate replaced from the user, once nothing signs with it",
      arguments: RetireArgs,
      execute: async (
        args: z.infer<typeof RetireArgs> & Injected,
        context: Ctx<GlobalArgs>,
      ) => {
        const g = context.globalArgs;
        const stored = await storedStatus(context);
        const own = ownFingerprint(g, stored);
        const previous = stored?.previousFingerprint;
        if (!previous) {
          throw new Error("There is no old key to retire.");
        }
        requireConfirm(args.confirm, previous);
        const conn = await connect(context, args._conn);
        const keys = await liveKeys(g, conn, context.signal);
        if (!has(keys, own)) {
          throw new Error(
            `Not deleted: the new key ${own} is not registered, so the user would be left without one.`,
          );
        }
        if (has(keys, previous)) await unregister(context, conn, previous);
        const rest = keys.filter((k) => k.fingerprint !== previous);
        return {
          dataHandles: [
            await write(context, stateOf(g, conn, rest, "present", own)),
          ],
        };
      },
    },
    delete: {
      description:
        "Remove the key from the user, and its record from swamp's data; also works once the user is gone. The dead private key stays in the vault until its entry is removed there",
      arguments: DeleteArgs,
      execute: async (
        args: z.infer<typeof DeleteArgs> & Injected,
        context: Ctx<GlobalArgs>,
      ) => {
        const g = context.globalArgs;
        const stored = await storedStatus(context);
        const own = ownFingerprint(g, stored);
        if (!own) {
          throw new Error(
            "Not deleted: this behavior has no key for that user.",
          );
        }
        requireConfirm(args.confirm, own);
        const conn = await connect(context, args._conn);
        const keys = await keysUnlessGone(context, conn, stored) ?? [];
        // Neither would be managed by anything once this record is gone.
        if (has(keys, stored?.previousFingerprint)) {
          throw new Error(
            `Not deleted: the old key ${stored?.previousFingerprint} is still registered. Run retire first.`,
          );
        }
        const next = await unfinishedPair(context, own);
        if (has(keys, next?.fingerprint)) {
          throw new Error(
            `Not deleted: a rotation to ${next?.fingerprint} was interrupted. Run rotate again to finish it first.`,
          );
        }
        if (has(keys, own)) await unregister(context, conn, own);
        const rest = keys.filter((k) => k.fingerprint !== own);
        // Before the status, so that a failure here can be run again.
        await context.deleteResource?.("key");
        // Also one that a rotate cut off at its very end left behind: it holds
        // the key deleted here, which a later rotate would register again.
        await context.deleteResource?.("next");
        return {
          dataHandles: [
            await write(context, stateOf(g, conn, rest, "deleted", own)),
          ],
        };
      },
    },
    sync: {
      description:
        "Check that the key is still registered, and list the user's other keys",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        const stored = await storedStatus(context);
        const keys = await keysUnlessGone(context, conn, stored) ?? [];
        const own = ownFingerprint(g, stored);
        const live = has(keys, own);
        if (!live) {
          context.logger?.warning("The key is not registered with the user");
        }
        return {
          dataHandles: [
            await write(
              context,
              stateOf(
                g,
                conn,
                keys,
                live ? "present" : "not_found",
                own,
                stored?.previousFingerprint,
              ),
            ),
          ],
        };
      },
    },
  },
};

closeClientsAfter(behavior.methods);
