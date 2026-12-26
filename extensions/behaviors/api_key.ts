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
  type ApiKey,
  errorText,
  isNotFound,
  iso,
  settled,
  withoutNulls,
} from "./_lib/oci.ts";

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

const NoArgs = z.object({});
const DeleteArgs = z.object({
  confirm: z.string().describe(
    "The key's fingerprint, to confirm. Whatever signs with the key stops working.",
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

/** The user's keys; with `settle`, a user OCI does not know yet is awaited. */
async function liveKeys(
  g: GlobalArgs,
  conn: Connection,
  settle?: { signal?: AbortSignal },
): Promise<ApiKey[]> {
  const list = () => conn.api.listApiKeys(g.targetUserId);
  try {
    return settle ? await settled(conn.api, list, settle.signal) : await list();
  } catch (e) {
    throw new Error(
      `Listing the API keys of ${g.targetUserId} failed: ${errorText(e)}`,
    );
  }
}

/** The fingerprint this behavior manages, if it has one yet. */
async function ownFingerprint(
  context: Ctx<GlobalArgs>,
): Promise<string | undefined> {
  const g = context.globalArgs;
  if (g.publicKey !== undefined) return fingerprintOf(g.publicKey);
  const stored = await context.readResource?.("status") as KeyState | null;
  // Not another user's key, should targetUserId have been changed.
  return stored?.targetUserId === g.targetUserId &&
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
  version: "2026.12.25.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    status: {
      description: "The key's live state; holds no secret",
      schema: KeyStateSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    key: {
      description:
        "The key pair create made, with the private key in the vault",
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
        const keys = await liveKeys(g, conn, { signal: context.signal });
        const own = await ownFingerprint(context);
        if (own && keys.some((k) => k.fingerprint === own)) {
          context.logger?.info("API key {fingerprint} is already registered", {
            fingerprint: own,
          });
          return {
            dataHandles: [
              await write(context, stateOf(g, conn, keys, "present", own)),
            ],
          };
        }
        if (keys.length >= MAX_KEYS) {
          throw new Error(
            `The user already has ${keys.length} API keys, OCI's limit: ${
              keys.map((k) => k.fingerprint).join(", ")
            }. Delete one first.`,
          );
        }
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
        await write(context, stateOf(g, conn, keys, "pending", fingerprint));
        context.logger?.info("Registering API key {fingerprint}", {
          fingerprint,
        });
        let key: ApiKey;
        try {
          key = await settled(
            conn.api,
            () => conn.api.uploadApiKey(g.targetUserId, publicKey),
            context.signal,
          );
        } catch (e) {
          throw new Error(
            `Registering API key ${fingerprint} failed: ${errorText(e)}`,
          );
        }
        dataHandles.push(
          await write(
            context,
            stateOf(
              g,
              conn,
              [...keys, { ...key, fingerprint }],
              "present",
              fingerprint,
            ),
          ),
        );
        return { dataHandles };
      },
    },
    delete: {
      description:
        "Remove the key from the user, and its record from swamp's data. The dead private key stays in the vault until its entry is removed there",
      arguments: DeleteArgs,
      execute: async (
        args: z.infer<typeof DeleteArgs> & Injected,
        context: Ctx<GlobalArgs>,
      ) => {
        const g = context.globalArgs;
        const own = await ownFingerprint(context);
        if (!own) {
          throw new Error(
            "Not deleted: this behavior has no key for that user.",
          );
        }
        requireConfirm(args.confirm, own);
        const conn = await connect(context, args._conn);
        if ((await liveKeys(g, conn)).some((k) => k.fingerprint === own)) {
          context.logger?.info("Deleting API key {fingerprint}", {
            fingerprint: own,
          });
          try {
            await conn.api.deleteApiKey(g.targetUserId, own);
          } catch (e) {
            if (!isNotFound(e)) {
              throw new Error(
                `Deleting API key ${own} failed: ${errorText(e)}`,
              );
            }
          }
        }
        const rest = (await liveKeys(g, conn)).filter((k) =>
          k.fingerprint !== own
        );
        // Before the status, so that a failure here can be run again.
        await context.deleteResource?.("key");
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
        const keys = await liveKeys(g, conn);
        const own = await ownFingerprint(context);
        const live = keys.some((k) => k.fingerprint === own);
        if (!live) {
          context.logger?.warning("The key is not registered with the user");
        }
        return {
          dataHandles: [
            await write(
              context,
              stateOf(g, conn, keys, live ? "present" : "not_found", own),
            ),
          ],
        };
      },
    },
  },
};

closeClientsAfter(behavior.methods);
