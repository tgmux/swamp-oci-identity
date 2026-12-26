/**
 * An OCI IAM policy: the statements that grant groups access.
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
  NAME,
  requireConfirm,
  sameTags,
} from "./_lib/common.ts";
import {
  errorText,
  isNotFound,
  iso,
  type Policy,
  type Tagged,
  withoutNulls,
} from "./_lib/oci.ts";

const GlobalArgsSchema = z.object({
  ...AuthArgsShape,
  policyName: NAME.describe("The policy's name, fixed at creation."),
  compartmentId: z.string().regex(
    /^ocid1\.(compartment|tenancy)\.[a-z0-9-]+\.\S*$/,
    "Must be a compartment or tenancy OCID",
  ).optional().describe(
    "Compartment the policy is attached to, fixed at creation. Its statements reach only this compartment and those below it. Default: the tenancy root.",
  ),
  description: DESCRIPTION.optional().describe(
    "What the policy is for. Required to create it.",
  ),
  statements: z.array(z.string().trim().min(1)).min(1).describe(
    "The policy statements, all of them: update replaces the live set. `group id <ocid>` and `compartment id <ocid>` survive renames.",
  ),
  freeformTags: FREEFORM_TAGS.optional().describe(
    "Free-form tags; when set, they replace all the policy's free-form tags.",
  ),
});
type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

const PolicyStateSchema = z.object({
  id: z.string().optional().describe("Policy OCID."),
  name: z.string(),
  compartmentId: z.string(),
  status: z.enum(["present", "not_found", "deleted"]),
  description: z.string().optional(),
  statements: z.array(z.string()),
  freeformTags: FREEFORM_TAGS.optional(),
  lifecycleState: z.string().optional(),
  timeCreated: z.string().optional(),
  drift: z.array(z.string()).describe("Settings that differ from the desired."),
  missingStatements: z.array(z.string()).describe(
    "Desired statements the live policy lacks.",
  ),
  extraStatements: z.array(z.string()).describe(
    "Live statements that are not desired.",
  ),
  syncedAt: z.string(),
});

const NoArgs = z.object({});
const DeleteArgs = z.object({
  confirm: z.string().describe("The policy's name, to confirm."),
});
type Args = Record<string, never> & Injected;

function statementDiff(want: string[], live: string[]) {
  const liveSet = new Set(live.map((s) => s.trim()));
  const wantSet = new Set(want.map((s) => s.trim()));
  return {
    missingStatements: [...wantSet].filter((s) => !liveSet.has(s)),
    extraStatements: [...liveSet].filter((s) => !wantSet.has(s)),
  };
}

function driftOf(g: GlobalArgs, live: Policy): string[] {
  const drift: string[] = [];
  if (g.description !== undefined && g.description !== live.description) {
    drift.push("description");
  }
  const d = statementDiff(g.statements, live.statements);
  if (d.missingStatements.length || d.extraStatements.length) {
    drift.push("statements");
  }
  if (g.freeformTags && !sameTags(g.freeformTags, live.freeformTags)) {
    drift.push("freeformTags");
  }
  return drift;
}

const home = (g: GlobalArgs, conn: Connection) =>
  g.compartmentId ?? conn.tenancyId;

async function lookup(
  g: GlobalArgs,
  conn: Connection,
): Promise<Tagged<Policy> | null> {
  try {
    const found = await conn.api.findPolicy(home(g, conn), g.policyName);
    return found ? await conn.api.getPolicy(found.id) : null;
  } catch (e) {
    throw new Error(`Reading policy ${g.policyName} failed: ${errorText(e)}`);
  }
}

function stateOf(
  g: GlobalArgs,
  conn: Connection,
  live: Policy | null,
  absent: "not_found" | "deleted" = "not_found",
): z.infer<typeof PolicyStateSchema> {
  return withoutNulls({
    id: live?.id,
    name: live?.name ?? g.policyName,
    compartmentId: live?.compartmentId ?? home(g, conn),
    status: live ? "present" as const : absent,
    description: live?.description,
    statements: live?.statements ?? [],
    freeformTags: live?.freeformTags,
    lifecycleState: live ? String(live.lifecycleState) : undefined,
    timeCreated: iso(live?.timeCreated),
    drift: live ? driftOf(g, live) : [],
    ...(live
      ? statementDiff(g.statements, live.statements)
      : { missingStatements: [], extraStatements: [] }),
    syncedAt: new Date().toISOString(),
  });
}

async function write(
  context: Ctx<GlobalArgs>,
  state: z.infer<typeof PolicyStateSchema>,
) {
  context.logger?.info("Recorded policy {name}: {status}", {
    name: state.name,
    status: state.status,
  });
  return {
    dataHandles: [await context.writeResource("policy", "policy", state)],
  };
}

/** IAM policy behavior. */
export const behavior = {
  type: "@dodgy-cloud/oci-identity/policy",
  version: "2026.12.25.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    policy: {
      description: "The policy's live statements and drift",
      schema: PolicyStateSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  checks: { "credential-arguments": credentialArgsCheck },
  methods: {
    create: {
      description:
        "Create the policy; one that already exists is adopted as it is (run update to apply the settings)",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        const existing = await lookup(g, conn);
        if (existing) {
          const state = stateOf(g, conn, existing.item);
          context.logger?.warning(
            "Policy {name} already exists; adopted it unchanged (drift: {drift})",
            { name: g.policyName, drift: state.drift.join(", ") || "none" },
          );
          return await write(context, state);
        }
        if (g.description === undefined) {
          throw new Error("Set description to create the policy.");
        }
        context.logger?.info("Creating policy {name}: {statements}", {
          name: g.policyName,
          statements: g.statements,
        });
        let policy: Policy;
        try {
          policy = await conn.api.createPolicy({
            compartmentId: home(g, conn),
            name: g.policyName,
            description: g.description,
            statements: g.statements,
            freeformTags: g.freeformTags,
          });
        } catch (e) {
          throw new Error(
            `Creating policy ${g.policyName} failed: ${errorText(e)}`,
          );
        }
        return await write(context, stateOf(g, conn, policy));
      },
    },
    update: {
      description:
        "Apply the settings that differ; the live statements are replaced by the desired ones",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        let live = await lookup(g, conn);
        if (!live) {
          throw new Error(
            `There is no policy named ${g.policyName} in ${
              home(g, conn)
            } (run create first).`,
          );
        }
        const drift = driftOf(g, live.item);
        if (drift.length) {
          const d = statementDiff(g.statements, live.item.statements);
          context.logger?.info(
            "Updating {drift} of policy {name}; adding {added}, removing {removed}",
            {
              drift: drift.join(", "),
              name: g.policyName,
              added: d.missingStatements,
              removed: d.extraStatements,
            },
          );
          try {
            await conn.api.updatePolicy(
              live.item.id,
              withoutNulls({
                description: drift.includes("description")
                  ? g.description
                  : undefined,
                statements: drift.includes("statements")
                  ? g.statements
                  : undefined,
                freeformTags: drift.includes("freeformTags")
                  ? g.freeformTags
                  : undefined,
              }),
              live.etag,
            );
          } catch (e) {
            throw new Error(
              `Updating policy ${g.policyName} failed: ${errorText(e)}`,
            );
          }
          live = await conn.api.getPolicy(live.item.id);
        }
        return await write(context, stateOf(g, conn, live.item));
      },
    },
    delete: {
      description: "Delete the policy and the access it grants",
      arguments: DeleteArgs,
      execute: async (
        args: z.infer<typeof DeleteArgs> & Injected,
        context: Ctx<GlobalArgs>,
      ) => {
        const g = context.globalArgs;
        requireConfirm(args.confirm, g.policyName);
        const conn = await connect(context, args._conn);
        const live = await lookup(g, conn);
        if (live) {
          context.logger?.info("Deleting policy {name}", {
            name: g.policyName,
          });
          try {
            await conn.api.deletePolicy(live.item.id, live.etag);
          } catch (e) {
            if (!isNotFound(e)) {
              throw new Error(
                `Deleting policy ${g.policyName} failed: ${errorText(e)}`,
              );
            }
          }
        } else {
          context.logger?.info("Policy {name} was already gone", {
            name: g.policyName,
          });
        }
        return await write(context, stateOf(g, conn, null, "deleted"));
      },
    },
    sync: {
      description:
        "Refresh the stored policy and list statements that were added or removed; records not_found when there is none",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        const live = await lookup(g, conn);
        const state = stateOf(g, conn, live?.item ?? null);
        if (state.drift.length) {
          context.logger?.warning("Policy {name} drifted: {drift}", {
            name: g.policyName,
            drift: state.drift.join(", "),
          });
        }
        return await write(context, state);
      },
    },
  },
};

closeClientsAfter(behavior.methods);
