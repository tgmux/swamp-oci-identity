/**
 * An OCI IAM group: what policies grant access to. Users join it through the
 * user behavior's `groupIds`.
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
  NAME,
  requireConfirm,
  sameTags,
} from "./_lib/common.ts";
import {
  errorText,
  type Group,
  isNotFound,
  iso,
  type Tagged,
  withoutNulls,
} from "./_lib/oci.ts";

const GlobalArgsSchema = z.object({
  ...AuthArgsShape,
  groupName: NAME.describe("The group's name, fixed at creation."),
  description: DESCRIPTION.optional().describe(
    "What the group is for. Required to create it.",
  ),
  freeformTags: FREEFORM_TAGS.optional().describe(
    "Free-form tags; when set, they replace all the group's free-form tags.",
  ),
});
type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

const GroupStateSchema = z.object({
  id: z.string().optional().describe(
    "Group OCID, for policies and users. Kept once the group is gone, so that what refers to it can still be deleted.",
  ),
  name: z.string(),
  tenancyId: z.string(),
  status: z.enum(["present", "not_found", "deleted"]),
  description: z.string().optional(),
  freeformTags: FREEFORM_TAGS.optional(),
  memberUserIds: z.array(z.string()).describe("OCIDs of the group's users."),
  lifecycleState: z.string().optional(),
  timeCreated: z.string().optional(),
  drift: z.array(z.string()).describe("Settings that differ from the desired."),
  syncedAt: z.string(),
});

const NoArgs = z.object({});
const DeleteArgs = z.object({
  confirm: z.string().describe("The group's name, to confirm."),
});
type Args = Record<string, never> & Injected;

function driftOf(g: GlobalArgs, live: Group): string[] {
  const drift: string[] = [];
  if (g.description !== undefined && g.description !== live.description) {
    drift.push("description");
  }
  if (g.freeformTags && !sameTags(g.freeformTags, live.freeformTags)) {
    drift.push("freeformTags");
  }
  return drift;
}

async function lookup(
  g: GlobalArgs,
  conn: Connection,
): Promise<Tagged<Group> | null> {
  try {
    const found = await conn.api.findGroup(conn.tenancyId, g.groupName);
    return found ? await conn.api.getGroup(found.id) : null;
  } catch (e) {
    throw new Error(`Reading group ${g.groupName} failed: ${errorText(e)}`);
  }
}

async function stateOf(
  g: GlobalArgs,
  conn: Connection,
  live: Group | null,
  absent: "not_found" | "deleted" = "not_found",
): Promise<z.infer<typeof GroupStateSchema>> {
  let memberUserIds: string[] = [];
  if (live) {
    try {
      memberUserIds = (await conn.api.listMemberships(conn.tenancyId, {
        groupId: live.id,
      })).map((m) => m.userId).sort();
    } catch (e) {
      throw new Error(
        `Listing the members of group ${g.groupName} failed: ${errorText(e)}`,
      );
    }
  }
  return withoutNulls({
    id: live?.id,
    name: live?.name ?? g.groupName,
    tenancyId: conn.tenancyId,
    status: live ? "present" as const : absent,
    description: live?.description,
    freeformTags: live?.freeformTags,
    memberUserIds,
    lifecycleState: live ? String(live.lifecycleState) : undefined,
    timeCreated: iso(live?.timeCreated),
    drift: live ? driftOf(g, live) : [],
    syncedAt: new Date().toISOString(),
  });
}

async function write(
  context: Ctx<GlobalArgs>,
  state: z.infer<typeof GroupStateSchema>,
) {
  context.logger?.info("Recorded group {name}: {status}", {
    name: state.name,
    status: state.status,
  });
  return {
    dataHandles: [
      await context.writeResource(
        "group",
        "group",
        await keepId(context, "group", state),
      ),
    ],
  };
}

/** IAM group behavior. */
export const behavior = {
  type: "@dodgy-cloud/oci-identity/group",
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
    group: {
      description: "The group's live state and members",
      schema: GroupStateSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  checks: { "credential-arguments": credentialArgsCheck },
  methods: {
    create: {
      description:
        "Create the group; one that already exists is adopted as it is (run update to apply the settings)",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        const existing = await lookup(g, conn);
        if (existing) {
          const state = await stateOf(g, conn, existing.item);
          context.logger?.warning(
            "Group {name} already exists; adopted it unchanged (drift: {drift})",
            { name: g.groupName, drift: state.drift.join(", ") || "none" },
          );
          return await write(context, state);
        }
        if (g.description === undefined) {
          throw new Error("Set description to create the group.");
        }
        context.logger?.info("Creating group {name}", { name: g.groupName });
        let group: Group;
        try {
          group = await conn.api.createGroup({
            compartmentId: conn.tenancyId,
            name: g.groupName,
            description: g.description,
            freeformTags: g.freeformTags,
          });
        } catch (e) {
          throw new Error(
            `Creating group ${g.groupName} failed: ${errorText(e)}`,
          );
        }
        // Brand new, so it has no members, and listing them could still 404.
        const state = await stateOf(g, conn, null);
        return await write(
          context,
          withoutNulls({
            ...state,
            id: group.id,
            status: "present" as const,
            description: group.description,
            freeformTags: group.freeformTags,
            lifecycleState: String(group.lifecycleState),
            timeCreated: iso(group.timeCreated),
          }),
        );
      },
    },
    update: {
      description: "Apply the settings that differ",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        let live = await lookup(g, conn);
        if (!live) {
          throw new Error(
            `There is no group named ${g.groupName} (run create first).`,
          );
        }
        const drift = driftOf(g, live.item);
        if (drift.length) {
          context.logger?.info("Updating {drift} of group {name}", {
            drift: drift.join(", "),
            name: g.groupName,
          });
          try {
            await conn.api.updateGroup(
              live.item.id,
              withoutNulls({
                description: drift.includes("description")
                  ? g.description
                  : undefined,
                freeformTags: drift.includes("freeformTags")
                  ? g.freeformTags
                  : undefined,
              }),
              live.etag,
            );
          } catch (e) {
            throw new Error(
              `Updating group ${g.groupName} failed: ${errorText(e)}`,
            );
          }
          live = await conn.api.getGroup(live.item.id);
        }
        return await write(context, await stateOf(g, conn, live.item));
      },
    },
    delete: {
      description:
        "Delete the group, which must have no users left. Policies that name it stop granting anything",
      arguments: DeleteArgs,
      execute: async (
        args: z.infer<typeof DeleteArgs> & Injected,
        context: Ctx<GlobalArgs>,
      ) => {
        const g = context.globalArgs;
        requireConfirm(args.confirm, g.groupName);
        const conn = await connect(context, args._conn);
        const live = await lookup(g, conn);
        if (live) {
          const { memberUserIds } = await stateOf(g, conn, live.item);
          if (memberUserIds.length) {
            throw new Error(
              `Not deleted: group ${g.groupName} still has ${memberUserIds.length} user(s): ${
                memberUserIds.join(", ")
              }. Remove them first.`,
            );
          }
          context.logger?.info("Deleting group {name}", { name: g.groupName });
          try {
            await conn.api.deleteGroup(live.item.id, live.etag);
          } catch (e) {
            if (!isNotFound(e)) {
              throw new Error(
                `Deleting group ${g.groupName} failed: ${errorText(e)}`,
              );
            }
          }
        } else {
          context.logger?.info("Group {name} was already gone", {
            name: g.groupName,
          });
        }
        return await write(context, {
          ...await stateOf(g, conn, null, "deleted"),
          id: live?.item.id,
        });
      },
    },
    sync: {
      description:
        "Refresh the stored group, its members and drift; records not_found when there is none",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        const live = await lookup(g, conn);
        return await write(context, await stateOf(g, conn, live?.item ?? null));
      },
    },
  },
};

closeClientsAfter(behavior.methods);
