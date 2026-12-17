/**
 * Runs the built package inside the real Workers runtime.
 *
 * Everything else in this suite runs under Node, which would let this package
 * break on Cloudflare Workers unnoticed: Workers forbids compiling
 * WebAssembly inside a request, and before compatibility date 2025-06-01 it
 * forbade it during startup too. These tests start `workerd` (the runtime
 * Workers itself runs, from the `workerd` npm package), load `dist/index.js`
 * into it, and verify inside a `fetch` handler.
 *
 * There is no skip: a missing `workerd` binary or a missing `dist/index.js`
 * (the `test` task builds it first) fails the suite.
 *
 * @module tests/workerd
 */

import { spawn, type ChildProcess } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import workerdBinary from "workerd";
import * as bcryptjs from "bcryptjs";

const bundle = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "index.js");

/** The Worker under test. It imports the published bundle, unmodified. */
const WORKER = `
import { verify } from "./bcrypt.js";

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const password = url.searchParams.get("password") ?? "";
    const stored = url.searchParams.get("stored") ?? "";
    // Yield first, so that two requests in flight at once take turns.
    await scheduler.wait(25);
    try {
      return Response.json({ verified: verify(password, stored) });
    } catch (error) {
      return Response.json({ code: error.code });
    }
  },
};
`;

interface Runtime {
  readonly origin: string;
  readonly stop: () => void;
}

/** A TCP port nothing is listening on. */
async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      server.close(() => {
        if (address !== null && typeof address === "object") resolve(address.port);
        else reject(new Error("could not reserve a port"));
      });
    });
  });
}

/**
 * Start `workerd` serving {@link WORKER} at the given compatibility date and
 * flags. Resolves once it answers; rejects with its output if it exits first,
 * which is what a Worker that fails during startup does.
 */
async function start(compatibilityDate: string, flags: readonly string[] = []): Promise<Runtime> {
  if (!existsSync(workerdBinary)) throw new Error(`no workerd binary at ${workerdBinary}`);
  if (!existsSync(bundle)) throw new Error(`no built bundle at ${bundle}; run the build first`);
  return launch(compatibilityDate, flags, 3);
}

/**
 * The port {@link freePort} found can be taken before workerd binds it; that
 * one failure is retried on a new port, up to `attempts` times.
 */
async function launch(
  compatibilityDate: string,
  flags: readonly string[],
  attempts: number,
): Promise<Runtime> {
  try {
    return await serve(compatibilityDate, flags, await freePort());
  } catch (error) {
    if (attempts > 1 && error instanceof PortTakenError) {
      return launch(compatibilityDate, flags, attempts - 1);
    }
    throw error;
  }
}

class PortTakenError extends Error {}

async function serve(
  compatibilityDate: string,
  flags: readonly string[],
  port: number,
): Promise<Runtime> {
  const directory = mkdtempSync(join(tmpdir(), "bcrypt-workerd-"));
  copyFileSync(bundle, join(directory, "bcrypt.js"));
  writeFileSync(join(directory, "worker.js"), WORKER);
  writeFileSync(
    join(directory, "config.capnp"),
    `using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [(name = "main", worker = .worker)],
  sockets = [(name = "http", address = "127.0.0.1:${port}", http = (), service = "main")],
);

const worker :Workerd.Worker = (
  modules = [
    (name = "worker.js", esModule = embed "worker.js"),
    (name = "bcrypt.js", esModule = embed "bcrypt.js"),
  ],
  compatibilityDate = "${compatibilityDate}",
  compatibilityFlags = [${flags.map((flag) => JSON.stringify(flag)).join(", ")}],
);
`,
  );

  const child: ChildProcess = spawn(workerdBinary, ["serve", join(directory, "config.capnp")], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  child.stdout?.on("data", (chunk: Buffer) => (output += chunk.toString()));
  child.stderr?.on("data", (chunk: Buffer) => (output += chunk.toString()));
  const exited = new Promise<number | null>((resolve) => child.once("exit", resolve));
  const stop = (): void => {
    child.kill("SIGKILL");
    rmSync(directory, { recursive: true, force: true });
  };

  const origin = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 20_000;
  const poll = async (): Promise<Runtime> => {
    const answered = await Promise.race([
      fetch(origin).then(
        () => true,
        () => false,
      ),
      exited.then(() => "exited" as const),
    ]);
    if (answered === true) return { origin, stop };
    if (answered === "exited") {
      stop();
      if (/address already in use/i.test(output)) throw new PortTakenError(output);
      throw new Error(`workerd exited during startup:\n${output}`);
    }
    if (Date.now() >= deadline) {
      stop();
      throw new Error(`workerd did not answer within 20 seconds:\n${output}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
    return poll();
  };
  return poll();
}

async function getJson(runtime: Runtime, path: string): Promise<Record<string, unknown>> {
  const response = await fetch(`${runtime.origin}${path}`);
  expect(response.status).toBe(200);
  const body: unknown = await response.json();
  expect(body).toBeTypeOf("object");
  return Object(body);
}

const STORED = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";
const PASSWORD = "correctbatteryhorsestapler";

const query = (password: string, stored: string) =>
  `/?${new URLSearchParams({ password, stored }).toString()}`;

describe("inside workerd at compatibility date 2025-06-01", () => {
  let runtime: Runtime;

  beforeAll(async () => {
    runtime = await start("2025-06-01");
  });

  afterAll(() => {
    runtime.stop();
  });

  it("verifies inside a fetch handler", async () => {
    expect(await getJson(runtime, query(PASSWORD, STORED))).toEqual({ verified: true });
    expect(await getJson(runtime, query("wrong", STORED))).toEqual({ verified: false });
  });

  it("verifies a hash bcryptjs wrote at a common cost", async () => {
    const stored = bcryptjs.hashSync("ünïcödé", 10);
    expect(await getJson(runtime, query("ünïcödé", stored))).toEqual({ verified: true });
  });

  it("keeps two overlapping requests apart", async () => {
    const [first, second] = await Promise.all([
      getJson(runtime, query(PASSWORD, STORED)),
      getJson(runtime, query("wrong", STORED)),
    ]);
    expect(first).toEqual({ verified: true });
    expect(second).toEqual({ verified: false });
  });

  it("refuses a malformed hash and a cost above the limit with typed errors", async () => {
    expect(await getJson(runtime, query(PASSWORD, "$2b$04$short"))).toEqual({
      code: "malformed-hash",
    });
    expect(await getJson(runtime, query(PASSWORD, STORED.replace("$04$", "$31$")))).toEqual({
      code: "unsupported-hash",
    });
  });
});

describe("module-scope compilation and the compatibility date", () => {
  it("fails during startup before 2025-06-01", async () => {
    await expect(start("2025-05-31")).rejects.toThrow(
      /WebAssembly\.Module\(\): Wasm code generation disallowed by embedder/,
    );
  });

  it("starts before 2025-06-01 with allow_eval_during_startup", async () => {
    const runtime = await start("2025-05-31", ["allow_eval_during_startup"]);
    try {
      expect(await getJson(runtime, query(PASSWORD, STORED))).toEqual({ verified: true });
    } finally {
      runtime.stop();
    }
  });

  it("fails during startup on a current date with disallow_eval_during_startup", async () => {
    await expect(start("2025-06-01", ["disallow_eval_during_startup"])).rejects.toThrow(
      /Wasm code generation disallowed by embedder/,
    );
  });
});
