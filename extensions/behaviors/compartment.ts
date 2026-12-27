/**
 * An OCI compartment: a container that policies and costs can be split by.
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
  abortableSleep,
  type Compartment,
  errorText,
  iso,
  settled,
  type Tagged,
  withoutNulls,
} from "./_lib/oci.ts";

const GlobalArgsSchema = z.object({
  ...AuthArgsShape,
  compartmentName: NAME.describe(
    "The compartment's name, by which it is found below its parent.",
  ),
  parentId: z.string().regex(
    /^ocid1\.(compartment|tenancy)\.[a-z0-9-]+\.\S*$/,
    "Must be a compartment or tenancy OCID",
  ).optional().describe(
    "Compartment it is directly inside, fixed at creation. Default: the tenancy root.",
  ),
  description: DESCRIPTION.optional().describe(
    "What the compartment is for. Required to create it.",
  ),
  freeformTags: FREEFORM_TAGS.optional().describe(
    "Free-form tags; when set, they replace all the compartment's free-form tags.",
  ),
});
type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

const CompartmentStateSchema = z.object({
  id: z.string().optional().describe(
    "Compartment OCID, for whatever goes in it. Kept once the compartment is gone, so that what refers to it can still be deleted.",
  ),
  name: z.string(),
  parentId: z.string(),
  tenancyId: z.string(),
  status: z.enum(["present", "not_found", "deleted"]),
  description: z.string().optional(),
  freeformTags: FREEFORM_TAGS.optional(),
  lifecycleState: z.string().optional(),
  timeCreated: z.string().optional(),
  drift: z.array(z.string()).describe("Settings that differ from the desired."),
  syncedAt: z.string(),
});
type State = z.infer<typeof CompartmentStateSchema>;

const NoArgs = z.object({});
const DeleteArgs = z.object({
  confirm: z.string().describe("The compartment's name, to confirm."),
});
type Args = Record<string, never> & Injected;

/** Looks at a deletion before giving up: 10 minutes at the usual wait. */
const MAX_LOOKS = 120;

function driftOf(g: GlobalArgs, live: Compartment): string[] {
  const drift: string[] = [];
  if (g.description !== undefined && g.description !== live.description) {
    drift.push("description");
  }
  if (g.freeformTags && !sameTags(g.freeformTags, live.freeformTags)) {
    drift.push("freeformTags");
  }
  return drift;
}

const parent = (g: GlobalArgs, conn: Connection) =>
  g.parentId ?? conn.tenancyId;

async function lookup(
  g: GlobalArgs,
  conn: Connection,
): Promise<Tagged<Compartment> | null> {
  try {
    const found = await conn.api.findCompartment(
      parent(g, conn),
      g.compartmentName,
    );
    return found ? await conn.api.getCompartment(found.id) : null;
  } catch (e) {
    throw new Error(
      `Reading compartment ${g.compartmentName} failed: ${errorText(e)}`,
    );
  }
}

function stateOf(
  g: GlobalArgs,
  conn: Connection,
  live: Compartment | null,
  absent: "not_found" | "deleted" = "not_found",
): State {
  return withoutNulls({
    id: live?.id,
    name: live?.name ?? g.compartmentName,
    parentId: parent(g, conn),
    tenancyId: conn.tenancyId,
    status: live ? "present" as const : absent,
    description: live?.description,
    freeformTags: live?.freeformTags,
    lifecycleState: live ? String(live.lifecycleState) : undefined,
    timeCreated: iso(live?.timeCreated),
    drift: live ? driftOf(g, live) : [],
    syncedAt: new Date().toISOString(),
  });
}

async function write(context: Ctx<GlobalArgs>, state: State) {
  if (state.id === undefined) {
    const stored = await context.readResource?.("compartment") as State | null;
    if (
      stored?.id !== undefined && stored.parentId === state.parentId &&
      stored.name.toLowerCase() === state.name.toLowerCase()
    ) state = { ...state, id: stored.id };
  }
  context.logger?.info("Recorded compartment {name}: {status}", {
    name: state.name,
    status: state.status,
  });
  return {
    dataHandles: [
      await context.writeResource("compartment", "compartment", state),
    ],
  };
}

/** Wait for the work request of a deletion, and throw if it fails. */
async function deletion(
  conn: Connection,
  workId: string,
  signal?: AbortSignal,
): Promise<void> {
  for (let i = 0; i < MAX_LOOKS; i++) {
    // Accepted already: a 404 only means OCI does not know the request yet.
    const { status, errors } = await settled(
      conn.api,
      () => conn.api.getWork(workId),
      signal,
    );
    if (status === "SUCCEEDED") return;
    if (status === "FAILED" || status === "CANCELED") {
      throw new Error(
        `OCI gave up (${status}): ${
          errors.join("; ") || "no reason given; is it empty?"
        }`,
      );
    }
    await abortableSleep(conn.api.workPollMs ?? 5000, signal);
  }
  throw new Error(`still running as ${workId}; run sync later`);
}

/** Compartment behavior. */
export const behavior = {
  type: "@dodgy-cloud/oci-identity/compartment",
  version: "2026.12.27.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    compartment: {
      description: "The compartment's live state and drift",
      schema: CompartmentStateSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  checks: { "credential-arguments": credentialArgsCheck },
  methods: {
    create: {
      description:
        "Create the compartment; one that already exists is adopted as it is (run update to apply the settings)",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        const existing = await lookup(g, conn);
        if (existing) {
          const state = stateOf(g, conn, existing.item);
          context.logger?.warning(
            "Compartment {name} already exists; adopted it unchanged (drift: {drift})",
            {
              name: g.compartmentName,
              drift: state.drift.join(", ") || "none",
            },
          );
          return await write(context, state);
        }
        if (g.description === undefined) {
          throw new Error("Set description to create the compartment.");
        }
        context.logger?.info("Creating compartment {name} in {parent}", {
          name: g.compartmentName,
          parent: parent(g, conn),
        });
        let live: Compartment;
        try {
          const { id } = await conn.api.createCompartment({
            compartmentId: parent(g, conn),
            name: g.compartmentName,
            description: g.description,
            freeformTags: g.freeformTags,
          });
          // What comes next goes inside it, so wait until OCI knows it.
          live = (await settled(
            conn.api,
            () => conn.api.getCompartment(id),
            context.signal,
          )).item;
        } catch (e) {
          throw new Error(
            `Creating compartment ${g.compartmentName} failed: ${errorText(e)}`,
          );
        }
        return await write(context, stateOf(g, conn, live));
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
            `There is no compartment named ${g.compartmentName} in ${
              parent(g, conn)
            } (run create first).`,
          );
        }
        const drift = driftOf(g, live.item);
        if (drift.length) {
          context.logger?.info("Updating {drift} of compartment {name}", {
            drift: drift.join(", "),
            name: g.compartmentName,
          });
          try {
            await conn.api.updateCompartment(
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
              `Updating compartment ${g.compartmentName} failed: ${
                errorText(e)
              }`,
            );
          }
          live = await conn.api.getCompartment(live.item.id);
        }
        return await write(context, stateOf(g, conn, live.item));
      },
    },
    delete: {
      description:
        "Delete the compartment, which must be empty, and wait until it is gone",
      arguments: DeleteArgs,
      execute: async (
        args: z.infer<typeof DeleteArgs> & Injected,
        context: Ctx<GlobalArgs>,
      ) => {
        const g = context.globalArgs;
        requireConfirm(args.confirm, g.compartmentName);
        const conn = await connect(context, args._conn);
        const live = await lookup(g, conn);
        if (live) {
          context.logger?.info("Deleting compartment {name}", {
            name: g.compartmentName,
          });
          try {
            await deletion(
              conn,
              await conn.api.deleteCompartment(live.item.id, live.etag),
              context.signal,
            );
          } catch (e) {
            throw new Error(
              `Deleting compartment ${g.compartmentName} failed: ${
                errorText(e)
              }`,
            );
          }
        } else {
          context.logger?.info("Compartment {name} was already gone", {
            name: g.compartmentName,
          });
        }
        return await write(context, {
          ...stateOf(g, conn, null, "deleted"),
          ...(live ? { id: live.item.id } : {}),
        });
      },
    },
    sync: {
      description:
        "Refresh the stored compartment and drift; records not_found when there is none",
      arguments: NoArgs,
      execute: async (args: Args, context: Ctx<GlobalArgs>) => {
        const g = context.globalArgs;
        const conn = await connect(context, args._conn);
        const live = await lookup(g, conn);
        return await write(context, stateOf(g, conn, live?.item ?? null));
      },
    },
  },
};

closeClientsAfter(behavior.methods);
