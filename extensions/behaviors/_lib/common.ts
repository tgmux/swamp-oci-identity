/**
 * What the identity behaviors share: the credential and location arguments,
 * opening a connection, the method context they use, field schemas and
 * pre-flight checks.
 *
 * @module
 */
import { z } from "npm:zod@4";
import {
  AUTH_TYPES,
  credentialsFrom,
  findHomeRegion,
  type IdentityApi,
  sdkApi,
  statusOf,
} from "./oci.ts";

/** Credential and location arguments, spread into each type's schema. */
export const AuthArgsShape = {
  auth: z.enum(AUTH_TYPES).optional().describe(
    "How to authenticate: api_key (a config file profile, or the key arguments), security_token (a session from `oci session authenticate`), instance_principal or resource_principal. Defaults to OCI_CLI_AUTH, else api_key.",
  ),
  tenancyId: z.string().optional().describe(
    "Tenancy OCID for API key authentication. Set it with userId, fingerprint and privateKey, or leave all four out to use the OCI config file.",
  ),
  userId: z.string().optional().describe(
    "User OCID the API key belongs to.",
  ),
  fingerprint: z.string().optional().describe(
    "Fingerprint of the API signing key.",
  ),
  privateKey: z.string().optional().meta({
    sensitive: true,
    description:
      "API signing private key (PEM). Wire with a vault.get(...) expression.",
  }),
  passphrase: z.string().optional().meta({
    sensitive: true,
    description:
      "Passphrase of privateKey, if it has one. Wire with a vault.get(...) expression. (A config file key's passphrase goes in the file as pass_phrase.)",
  }),
  configFile: z.string().optional().describe(
    "OCI config file for api_key and security_token auth. Default ~/.oci/config.",
  ),
  profile: z.string().optional().describe(
    "Profile in the config file. Default DEFAULT.",
  ),
  region: z.string().regex(/^[a-z]{2}(-[a-z]+)+-[0-9]+$/).optional()
    .describe(
      "Any subscribed region, e.g. eu-frankfurt-1, used to look up the home region. Defaults to the profile's region or the instance's; with key arguments, set this or homeRegion.",
    ),
  homeRegion: z.string().regex(/^[a-z]{2}(-[a-z]+)+-[0-9]+$/).optional()
    .describe(
      "The tenancy's home region, the only one that accepts identity changes. Looked up through `region` when omitted.",
    ),
};

/** The credential arguments as a type. */
export type AuthGlobals = {
  [K in keyof typeof AuthArgsShape]?: z.infer<typeof AuthArgsShape[K]>;
};

/** Group and policy names, as OCI limits them. */
export const NAME = z.string().regex(
  /^[A-Za-z0-9._-]{1,100}$/,
  "Names are 1-100 letters, digits, periods, hyphens and underscores",
);

export const DESCRIPTION = z.string().min(1).max(400);
export const FREEFORM_TAGS = z.record(z.string(), z.string());

/** Refuse a delete whose `confirm` is not the resource's name. */
export function requireConfirm(confirm: string, expected: string): void {
  if (confirm !== expected) {
    throw new Error(`Not deleted: confirm must be exactly "${expected}".`);
  }
}

/** True when both tag maps hold the same pairs. */
export function sameTags(
  a: Record<string, string> | undefined,
  b: Record<string, string> | undefined,
): boolean {
  const flat = (t: Record<string, string> = {}) =>
    JSON.stringify(Object.entries(t).sort(([x], [y]) => x < y ? -1 : 1));
  return flat(a) === flat(b);
}

/** A logger as the behaviors use it. */
export interface Logger {
  info: (msg: string, props?: Record<string, unknown>) => void;
  warning: (msg: string, props?: Record<string, unknown>) => void;
  debug?: (msg: string, props?: Record<string, unknown>) => void;
}

/** The method context fields the behaviors use. */
export interface Ctx<G> {
  globalArgs: G;
  signal?: AbortSignal;
  logger?: Logger;
  writeResource: (
    specName: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<{ name: string }>;
  readResource?: (
    instanceName: string,
  ) => Promise<Record<string, unknown> | null>;
  deleteResource?: (instanceName: string) => Promise<void>;
}

/** An open connection: the API in the home region, and the tenancy. */
export interface Connection {
  api: IdentityApi;
  tenancyId: string;
  /** Fingerprint of the API key that signs the calls, if one does. */
  signedWith?: string;
  /** Whether OCI lets the user sign with this key yet. */
  accepts?(key: {
    userId: string;
    fingerprint: string;
    privateKey: string;
  }): Promise<boolean>;
}

/**
 * Tests pass a connection through the `_conn` method argument; it is not
 * part of any arguments schema.
 */
export interface Injected {
  _conn?: Connection;
}

/** The clients each method call opened, closed by {@link closeClientsAfter}. */
const opened = new WeakMap<object, IdentityApi[]>();

/**
 * Open the API from the context's global arguments, or use the one a test
 * injected. The client is closed when the method ends, if the method is
 * set up with {@link closeClientsAfter}.
 */
export async function connect(
  context: { globalArgs: AuthGlobals; signal?: AbortSignal },
  injected?: Connection,
): Promise<Connection> {
  const g = context.globalArgs;
  const sig = context.signal ?? new AbortController().signal;
  let conn = injected;
  if (!conn) {
    const credentials = await credentialsFrom({
      ...g,
      region: g.region ?? g.homeRegion,
    });
    let home = g.homeRegion;
    if (!home) {
      const region = g.region ?? credentials.region;
      if (!region) {
        throw new Error(
          "Set region or homeRegion: the credentials carry no region.",
        );
      }
      home = await findHomeRegion(credentials, region, sig);
    }
    conn = {
      api: sdkApi(credentials, home, sig),
      tenancyId: credentials.tenancyId,
      signedWith: fingerprintIn(await credentials.provider.getKeyId()),
      accepts: async (key) => {
        const own = await credentialsFrom({
          ...key,
          tenancyId: credentials.tenancyId,
          region: home,
        });
        const api = sdkApi(own, home, sig);
        try {
          await api.getUser(key.userId);
          return true;
        } catch (e) {
          // 401 is a signature OCI does not accept; a 404 is a denied call,
          // from a user it has recognized.
          if (statusOf(e) === 401) return false;
          if (statusOf(e) === 404) return true;
          throw e;
        } finally {
          api.close?.();
        }
      },
    };
  }
  const list = opened.get(context) ?? [];
  list.push(conn.api);
  opened.set(context, list);
  return conn;
}

/** The fingerprint in an API key's `<tenancy>/<user>/<fingerprint>` id. */
export function fingerprintIn(keyId: string): string | undefined {
  return /^[^/]+\/[^/]+\/((?:[0-9a-f]{2}:){15}[0-9a-f]{2})$/i.exec(keyId)?.[1]
    .toLowerCase();
}

/**
 * The state with the OCID last recorded for a resource that is gone. Other
 * behaviors take the id from the stored data, and could not run their own
 * delete once it was missing there.
 */
export async function keepId<
  S extends { id?: string; name: string; tenancyId: string },
>(
  context: Pick<Ctx<unknown>, "readResource">,
  instance: string,
  state: S,
): Promise<S> {
  if (state.id !== undefined) return state;
  const stored = await context.readResource?.(instance) as S | null;
  const same = stored?.tenancyId === state.tenancyId &&
    stored.name.toLowerCase() === state.name.toLowerCase();
  return same && stored.id !== undefined ? { ...state, id: stored.id } : state;
}

/**
 * Pre-flight check shared by every type: the credential arguments are
 * coherent. Runs without calling OCI.
 */
export const credentialArgsCheck = {
  description:
    "The credential arguments are coherent: all four key arguments or none, and not mixed with configFile/profile or a principal",
  labels: ["policy"],
  execute: (context: { globalArgs: AuthGlobals }) => {
    const g = context.globalArgs;
    const keys = [g.tenancyId, g.userId, g.fingerprint, g.privateKey];
    const set = keys.filter((v) => v !== undefined).length;
    const errors: string[] = [];
    if (g.passphrase !== undefined && g.privateKey === undefined) {
      errors.push(
        "passphrase goes with privateKey; a config file key's passphrase belongs in the file (pass_phrase).",
      );
    }
    if (set > 0 && set < 4) {
      errors.push(
        "Set all of tenancyId, userId, fingerprint and privateKey, or none of them.",
      );
    }
    if (set > 0 && (g.configFile !== undefined || g.profile !== undefined)) {
      errors.push("Key arguments and configFile/profile cannot be combined.");
    }
    if (set > 0 && g.auth !== undefined && g.auth !== "api_key") {
      errors.push(`Key arguments cannot be used with auth "${g.auth}".`);
    }
    if (set > 0 && !g.region && !g.homeRegion) {
      errors.push(
        "Set region or homeRegion when authenticating with key arguments.",
      );
    }
    return Promise.resolve(
      errors.length ? { pass: false, errors } : { pass: true },
    );
  },
};

/**
 * Make every method close the clients it opened when it ends, however it
 * ends. It changes the methods in place, so `methods` can stay an object
 * literal in the behavior's file, where the registry reads it.
 */
export function closeClientsAfter(
  methods: Record<string, { execute: unknown }>,
): void {
  for (const method of Object.values(methods)) {
    const execute = method.execute as (
      args: unknown,
      context: object,
    ) => Promise<unknown>;
    method.execute = async (args: unknown, context: object) => {
      try {
        return await execute(args, context);
      } finally {
        for (const api of opened.get(context) ?? []) {
          try {
            api.close?.();
          } catch {
            // Closing is tidying up; the method's outcome stands.
          }
        }
        opened.delete(context);
      }
    };
  }
}
