/**
 * Tests of the real OCI SDK wiring in _lib/oci.ts, with `fetch` stubbed out:
 * signing, the home region, paging, retries and field names. No network
 * calls are made.
 *
 * @module
 */
import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.19";
import {
  credentialsFrom,
  errorText,
  findHomeRegion,
  type IdentityApi,
  sdkApi,
} from "./_lib/oci.ts";
import { credentialArgsCheck, fingerprintIn } from "./_lib/common.ts";

const TENANCY = "ocid1.tenancy.oc1..aaaatest";
const USER = "ocid1.user.oc1..aaaatest";
const FINGERPRINT = "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff";

/** A fresh RSA private key as PKCS#8 PEM. */
async function pem(): Promise<string> {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const der = new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", pair.privateKey),
  );
  const b64 = btoa(String.fromCharCode(...der)).match(/.{1,64}/g)!.join("\n");
  return `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----\n`;
}

interface Seen {
  method: string;
  url: string;
  headers: Headers;
  body: Uint8Array | null;
  signal?: AbortSignal;
}

/** Replace fetch for the duration of `fn`. */
async function withFetch(
  respond: (call: number, seen: Seen) => Response | Promise<Response>,
  fn: (seen: Seen[]) => Promise<void>,
) {
  const original = globalThis.fetch;
  const seen: Seen[] = [];
  globalThis.fetch = (async (
    input: Request | URL | string,
    init?: RequestInit,
  ) => {
    const request = input instanceof Request ? input : undefined;
    const signal = init?.signal ?? request?.signal ?? undefined;
    let body: Uint8Array | null = null;
    const raw = init?.body ??
      (request ? await request.clone().arrayBuffer() : null);
    if (raw instanceof Uint8Array) body = raw;
    else if (raw instanceof ArrayBuffer) body = new Uint8Array(raw);
    else if (typeof raw === "string") body = new TextEncoder().encode(raw);
    else if (raw instanceof ReadableStream) {
      body = new Uint8Array(await new Response(raw).arrayBuffer());
    }
    const s: Seen = {
      method: init?.method ?? request?.method ?? "GET",
      url: String(request?.url ?? input),
      headers: new Headers(init?.headers ?? request?.headers),
      body,
      signal: signal ?? undefined,
    };
    seen.push(s);
    if (signal?.aborted) throw signal.reason;
    return await respond(seen.length, s);
  }) as typeof fetch;
  try {
    await fn(seen);
  } finally {
    globalThis.fetch = original;
  }
}

function json(status: number, body: unknown, headers = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "opc-request-id": "req-1",
      ...headers,
    },
  });
}

const opts = { sanitizeOps: false, sanitizeResources: false };

const never = new AbortController().signal;

async function credentials() {
  return await credentialsFrom({
    tenancyId: TENANCY,
    userId: USER,
    fingerprint: FINGERPRINT,
    // Stored on one line, as a vault value often is.
    privateKey: (await pem()).replaceAll("\n", "\\n"),
  });
}

async function withApi(
  respond: Parameters<typeof withFetch>[0],
  fn: (api: IdentityApi, seen: Seen[]) => Promise<void>,
) {
  const api = sdkApi(await credentials(), "us-chicago-1", never);
  await withFetch(respond, async (seen) => {
    try {
      await fn(api, seen);
    } finally {
      api.close?.();
    }
  });
}
const bodyOf = (s: Seen) => JSON.parse(new TextDecoder().decode(s.body!));

Deno.test({
  name: "the home region is looked up through any region, signed",
  ...opts,
  fn: async () => {
    const c = await credentials();
    assertEquals(c.tenancyId, TENANCY);
    await withFetch(() =>
      json(200, [
        { regionName: "eu-frankfurt-1", isHomeRegion: false },
        { regionName: "us-chicago-1", isHomeRegion: true },
      ]), async (seen) => {
      assertEquals(
        await findHomeRegion(c, "eu-frankfurt-1", never),
        "us-chicago-1",
      );
      assertStringIncludes(seen[0].url, "identity.eu-frankfurt-1.");
      assertStringIncludes(
        seen[0].headers.get("authorization") ?? "",
        `keyId="${TENANCY}/${USER}/${FINGERPRINT}"`,
      );
    });
  },
});

Deno.test({
  name: "find follows pages, matches whole names and skips deleted ones",
  ...opts,
  fn: async () => {
    await withApi(
      (n) =>
        n === 1
          ? json(200, [
            { id: "1", name: "svc-2", lifecycleState: "ACTIVE" },
            { id: "2", name: "svc", lifecycleState: "DELETED" },
          ], { "opc-next-page": "p2" })
          : json(200, [{ id: "3", name: "SVC", lifecycleState: "ACTIVE" }]),
      async (api, seen) => {
        assertEquals((await api.findUser(TENANCY, "svc"))?.id, "3");
        assertEquals(seen.length, 2);
        assertStringIncludes(seen[0].url, "identity.us-chicago-1.");
        assertStringIncludes(seen[1].url, "page=p2");
      },
    );
  },
});

Deno.test({
  name: "the DB capability is sent under the name OCI's update call uses",
  ...opts,
  fn: async () => {
    await withApi(() => json(200, {}), async (api, seen) => {
      await api.updateCapabilities("u", {
        canUseDbCredentials: false,
        canUseApiKeys: true,
      });
      assertEquals(bodyOf(seen[0]), {
        canUseDBCredentials: false,
        canUseApiKeys: true,
      });
    });
  },
});

Deno.test({
  name: "changes carry the ETag and are not repeated after a server error",
  ...opts,
  fn: async () => {
    await withApi(
      () => json(500, { code: "InternalError", message: "x" }),
      async (api, seen) => {
        const e = await assertRejects(() =>
          api.updatePolicy("p", { description: "d" }, "etag-1")
        );
        assertStringIncludes(errorText(e), "500 InternalError");
        assertEquals(seen.length, 1);
        assertEquals(seen[0].headers.get("if-match"), "etag-1");
      },
    );
  },
});

Deno.test({
  name: "getPolicy returns the ETag of the response",
  ...opts,
  fn: async () => {
    await withApi(
      () => json(200, { id: "p", name: "n", statements: [] }, { etag: "e9" }),
      async (api) => {
        assertEquals((await api.getPolicy("p")).etag, "e9");
      },
    );
  },
});

Deno.test({
  name: "a compartment's deletion is followed through its work request",
  ...opts,
  fn: async () => {
    await withApi(
      (n) =>
        n === 1 ? json(202, {}, { "opc-work-request-id": "w1" }) : json(200, {
          id: "w1",
          status: "FAILED",
          errors: [{ code: "x", message: "not empty" }],
        }),
      async (api, seen) => {
        const work = await api.deleteCompartment("c1", "e1");
        assertEquals(work, "w1");
        assertEquals(seen[0].headers.get("if-match"), "e1");
        assertEquals(await api.getWork(work), {
          status: "FAILED",
          errors: ["not empty"],
        });
        assertStringIncludes(seen[1].url, "/workRequests/w1");
      },
    );
  },
});

Deno.test("the credential check wants a region with key arguments", async () => {
  const key = {
    tenancyId: "t",
    userId: "u",
    fingerprint: "f",
    privateKey: "k",
  };
  const pass = async (g: object) =>
    (await credentialArgsCheck.execute({ globalArgs: g })).pass;
  assert(!await pass(key));
  assert(await pass({ ...key, homeRegion: "us-chicago-1" }));
  assert(!await pass({ tenancyId: "t" }));
  assert(await pass({ profile: "dodgy" }));
});

Deno.test("the signing key's fingerprint is read from the SDK's key id", async () => {
  const { provider } = await credentialsFrom({
    tenancyId: TENANCY,
    userId: USER,
    fingerprint: FINGERPRINT,
    privateKey: await pem(),
    region: "us-chicago-1",
  });
  assertEquals(fingerprintIn(await provider.getKeyId()), FINGERPRINT);
  assertEquals(fingerprintIn("ST$abc.def.ghi"), undefined);
});
