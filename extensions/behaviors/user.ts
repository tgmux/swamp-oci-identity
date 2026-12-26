/**
 * An OCI IAM user, the credential types it may have and the groups it is in.
 * Meant for service users: give it API keys only, and one group.
 *
 * @module
 */
import { z } from "npm:zod@4";
import {
  AuthArgsShape,
  closeClientsAfter,
  connect,
  type Connection,
  credentialArgsCheck,
  type Ctx,
  DESCRIPTION,
  FREEFORM_TAGS,
  type Injected,
  keepId,
  requireConfirm,
  sameTags,
} from "./_lib/common.ts";
import {
  CAPABILITIES,
  type Capabilities,
  errorText,
  isNotFound,
  iso,
  type Membership,
  settled,
  type Tagged,
  type User,
  withoutNulls,
} from "./_lib/oci.ts";

const CapabilitiesSchema = z.object({
  canUseConsolePassword: z.boolean().optional(),
  canUseApiKeys: z.boolean().optional(),
  canUseAuthTokens: z.boolean().optional(),
  canUseSmtpCredentials: z.boolean().optional(),
  canUseDbCredentials: z.boolean().optional(),
  canUseCustomerSecretKeys: z.boolean().optional(),
  canUseOAuth2ClientCredentials: z.boolean().optional(),
});

const GlobalArgsSchema = z.object({
  ...AuthArgsShape,
  userName: z.string().regex(
    /^[A-Za-z0-9._+@-]{1,100}$/,
    "User names are 1-100 letters, digits, periods, hyphens, underscores, + and @",
  ).describe("The user's name (login), fixed at creation."),
  description: DESCRIPTION.optional().describe(
    "Who or what the user is. Required to create it.",
  ),
  email: z.email().optional().describe(
    "Email, unique in the tenancy. Tenancies with identity domains require one unless the domain is set not to.",
  ),
  capabilities: CapabilitiesSchema.optional().describe(
    "Which credential types the user may have. Those left out are not managed; OCI allows new users all of them.",
  ),
  groupIds: z.array(
    z.string().regex(
      /^ocid1\.group\.[a-z0-9-]+\.\S*$/,
      "Must be a group OCID (ocid1.group...)",
    ),
  ).optional().describe(
    "OCIDs of all the groups the user belongs to: update also removes it from any other. Leave out to not manage membership.",
  ),
  freeformTags: FREEFORM_TAGS.optional().describe(
    "Free-form tags; when set, they replace all the user's free-form tags.",
  ),
});
type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

const UserStateSchema = z.object({
  id: z.string().optional().describe(
    "User OCID, for the api-key behavior. Kept once the user is gone, so that its api-key can still be deleted.",
  ),
  name: z.string(),
  tenancyId: z.string(),
  status: z.enum(["present", "not_found", "deleted"]),
  description: z.string().optional(),
  email: z.string().optional(),
  capabilities: CapabilitiesSchema.optional(),
  groupIds: z.array(z.string()).describe("OCIDs of the groups it is in."),
  freeformTags: FREEFORM_TAGS.optional(),
  isMfaActivated: z.boolean().optional(),
  lifecycleState: z.string().optional(),
  timeCreated: z.string().optional(),
  drift: z.array(z.string()).describe("Settings that differ from the desired."),
  syncedAt: z.string(),
});

const NoArgs = z.object({});
const DeleteArgs = z.object({
  confirm: z.string().describe("The user's name, to confirm."),
});
type Args = Record<string, never> & Injected;

interface Live extends Tagged<User> {
  memberships: Membership[];
}

/** The desired capabilities the live user does not have. */
function capabilityChanges(g: GlobalArgs, live: User): Capabilities {
  const changes: Capabilities = {};
  for (const c of CAPABILITIES) {
    const want = g.capabilities?.[c];
    if (want !== undefined && want !== live.capabilities?.[c]) {
      changes[c] = want;
    }
  }
  return changes;
}

function groupChanges(g: GlobalArgs, live: Live) {
  if (!g.groupIds) return { add: [], remove: [] };
  const want = new Set(g.groupIds);
  const have = new Set(live.memberships.map((m) => m.groupId));
  return {
    add: [...want].filter((id) => !have.has(id)),
    remove: live.memberships.filter((m) => !want.has(m.groupId)),
  };
}

function driftOf(g: GlobalArgs, live: Live): string[] {
  const u = live.item;
  const drift: string[] = [];
  if (g.description !== undefined && g.description !== u.description) {
    drift.push("description");
  }
  if (
    g.email !== undefined && g.email.toLowerCase() !== u.email?.toLowerCase()
  ) {
    drift.push("email");
  }
  if (g.freeformTags && !sameTags(g.freeformTags, u.freeformTags)) {
    drift.push("freeformTags");
  }
  for (const c of Object.keys(capabilityChanges(g, u))) {
    drift.push(`capabilities.${c}`);
  }
  const groups = groupChanges(g, live);
  if (groups.add.length || groups.remove.length) drift.push("groupIds");
  return drift;
}

async function read(conn: Connection, userId: string): Promise<Live> {
  const user = await conn.api.getUser(userId);
  const memberships = await conn.api.listMemberships(conn.tenancyId, {
    userId,
  });
  return { ...user, memberships };
}

async function lookup(g: GlobalArgs, conn: Connection): Promise<Live | null> {
  try {
    const found = await conn.api.findUser(conn.tenancyId, g.userName);
    return found ? await read(conn, found.id) : null;
  } catch (e) {
    throw new Error(`Reading user ${g.userName} failed: ${errorText(e)}`);
  }
}

function stateOf(
  g: GlobalArgs,
  conn: Connection,
  live: Live | null,
  absent: "not_found" | "deleted" = "not_found",
): z.infer<typeof UserStateSchema> {
  const u = live?.item;
  return withoutNulls({
    id: u?.id,
    name: u?.name ?? g.userName,
    tenancyId: conn.tenancyId,
    status: u ? "present" as const : absent,
    description: u?.description,
    email: u?.email,
    capabilities: u?.capabilities ? withoutNulls(u.capabilities) : undefined,
    groupIds: (live?.memberships ?? []).map((m) => m.groupId).sort(),
    freeformTags: u?.freeformTags,
    isMfaActivated: u?.isMfaActivated,
    lifecycleState: u ? String(u.lifecycleState) : undefined,
    timeCreated: iso(u?.timeCreated),
    drift: live ? driftOf(g, live) : [],
    syncedAt: new Date().toISOString(),
  });
}

/**
 * Bring capabilities and groups to the desired state. Groups are left first
 * and joined last, so a run that stops halfway leaves too little access
 * rather than too much.
 */
async function applyAccess(
  g: GlobalArgs,
  conn: Connection,
  live: Live,
  signal?: AbortSignal,
): Promise<void> {
  const id = live.item.id;
  const groups = groupChanges(g, live);
  for (const m of groups.remove) {
    try {
      await conn.api.removeMembership(m.id);
    } catch (e) {
      if (!isNotFound(e)) throw e;
    }
  }
  const caps = capabilityChanges(g, live.item);
  if (Object.keys(caps).length) {
    await settled(
      conn.api,
      () => conn.api.updateCapabilities(id, caps),
      signal,
    );
  }
  for (const groupId of groups.add) {
    await settled(
      conn.api,
      () => conn.api.addMembership(id, groupId),
      signal,
    );
  }
}

async function write(
  context: Ctx<GlobalArgs>,
  state: z.infer<typeof UserStateSchema>,
) {
  context.logger?.info("Recorded user {name}: {status}", {
    name: state.name,
    status: state.status,
  });
  return {
    dataHandles: [
      await context.writeResource(
        "user",
        "user",
        await keepId(context, "user", state),
      ),
    ],
  };
}

/** IAM user behavior. */
export const behavior = {
  type: "@dodgy-cloud/oci-identity/user",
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
    user: {
      description: "The user's live state, capabilities and groups",
      schema: UserStateSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  checks: { "credential-arguments": credentialArgsCheck },
  methods: {
    create: {
      description:
        "Create the user, then set its capabilities and groups; one that already exists is adopted as it is (run update to apply the settings)",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        const existing = await lookup(g, conn);
        if (existing) {
          const state = stateOf(g, conn, existing);
          context.logger?.warning(
            "User {name} already exists; adopted it unchanged (drift: {drift})",
            { name: g.userName, drift: state.drift.join(", ") || "none" },
          );
          return await write(context, state);
        }
        if (g.description === undefined) {
          throw new Error("Set description to create the user.");
        }
        context.logger?.info("Creating user {name}", { name: g.userName });
        let user: User;
        try {
          user = await conn.api.createUser({
            compartmentId: conn.tenancyId,
            name: g.userName,
            description: g.description,
            email: g.email,
            freeformTags: g.freeformTags,
          });
        } catch (e) {
          throw new Error(
            `Creating user ${g.userName} failed: ${errorText(e)}`,
          );
        }
        try {
          await applyAccess(
            g,
            conn,
            { item: user, memberships: [] },
            context.signal,
          );
          const live = await settled(
            conn.api,
            () => read(conn, user.id),
            context.signal,
          );
          return await write(context, stateOf(g, conn, live));
        } catch (e) {
          throw new Error(
            `User ${g.userName} was created (${user.id}), but setting its capabilities and groups failed: ${
              errorText(e)
            }. Run update to finish.`,
          );
        }
      },
    },
    update: {
      description:
        "Apply the settings that differ, including leaving groups that are not in groupIds",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        let live = await lookup(g, conn);
        if (!live) {
          throw new Error(
            `There is no user named ${g.userName} (run create first).`,
          );
        }
        const drift = driftOf(g, live);
        if (drift.length) {
          context.logger?.info("Updating {drift} of user {name}", {
            drift: drift.join(", "),
            name: g.userName,
          });
          const details = withoutNulls({
            description: drift.includes("description")
              ? g.description
              : undefined,
            email: drift.includes("email") ? g.email : undefined,
            freeformTags: drift.includes("freeformTags")
              ? g.freeformTags
              : undefined,
          });
          try {
            if (Object.keys(details).length) {
              await conn.api.updateUser(live.item.id, details, live.etag);
            }
            await applyAccess(g, conn, live, context.signal);
            live = await read(conn, live.item.id);
          } catch (e) {
            throw new Error(
              `Updating user ${g.userName} failed: ${errorText(e)}`,
            );
          }
        }
        return await write(context, stateOf(g, conn, live));
      },
    },
    delete: {
      description:
        "Take the user out of its groups and delete it, with all its credentials",
      arguments: DeleteArgs,
      execute: async (
        args: z.infer<typeof DeleteArgs> & Injected,
        context: Ctx<GlobalArgs>,
      ) => {
        const g = context.globalArgs;
        requireConfirm(args.confirm, g.userName);
        const conn = await connect(context, args._conn);
        const live = await lookup(g, conn);
        if (live) {
          context.logger?.info("Deleting user {name}", { name: g.userName });
          try {
            // OCI refuses to delete a user that is still in a group.
            await applyAccess(
              { ...g, capabilities: undefined, groupIds: [] },
              conn,
              live,
              context.signal,
            );
            // Without its ETag: OCI passes that on to the user's API keys,
            // where it does not match, and refuses the whole delete.
            await conn.api.deleteUser(live.item.id);
          } catch (e) {
            if (!isNotFound(e)) {
              throw new Error(
                `Deleting user ${g.userName} failed: ${errorText(e)}`,
              );
            }
          }
        } else {
          context.logger?.info("User {name} was already gone", {
            name: g.userName,
          });
        }
        return await write(context, {
          ...stateOf(g, conn, null, "deleted"),
          id: live?.item.id,
        });
      },
    },
    sync: {
      description:
        "Refresh the stored user, its groups and drift; records not_found when there is none",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        const state = stateOf(g, conn, await lookup(g, conn));
        if (state.drift.length) {
          context.logger?.warning("User {name} drifted: {drift}", {
            name: g.userName,
            drift: state.drift.join(", "),
          });
        }
        return await write(context, state);
      },
    },
  },
};

closeClientsAfter(behavior.methods);
