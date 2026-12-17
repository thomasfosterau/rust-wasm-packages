/**
 * Times the implementations that load in Cloudflare's runtime, inside a real
 * `workerd` at compatibility date 2025-06-01. Each figure is a client-side
 * round trip of one request that hashes once, after a warm-up request.
 */

import { spawn } from "node:child_process";
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import workerd from "workerd";
import type { Profile } from "./cases.ts";

/** Absolute path of the `workerd` binary for this platform. */
export const workerdBinary = typeof workerd === "string" ? workerd : workerd.default;

export const COMPATIBILITY_DATE = "2025-06-01";

/** The ES module bundles the Worker imports, unmodified, as the packages publish them. */
const MODULES = {
  "argon2.js": fileURLToPath(import.meta.resolve("@thomasfosterau/argon2")),
  // Its `main` is UMD; `module` names the ES module build.
  "hash-wasm.js": join(dirname(fileURLToPath(import.meta.resolve("hash-wasm"))), "index.esm.js"),
};

const WORKER = `
import { hash } from "./argon2.js";
import { argon2id } from "./hash-wasm.js";

const implementations = {
  "@thomasfosterau/argon2": async (salt, { memoryKiB, iterations, parallelism }) =>
    hash("correct horse battery staple", { salt, hashLength: 32, memoryKiB, iterations, parallelism }),
  "hash-wasm": (salt, { memoryKiB, iterations, parallelism }) =>
    argon2id({
      password: "correct horse battery staple",
      salt,
      memorySize: memoryKiB,
      iterations,
      parallelism,
      hashLength: 32,
      outputType: "encoded",
    }),
};

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/") return new Response("ok");
    const run = implementations[url.searchParams.get("implementation")];
    if (run === undefined) return new Response("unknown implementation", { status: 404 });
    const profile = {
      memoryKiB: Number(url.searchParams.get("memoryKiB")),
      iterations: Number(url.searchParams.get("iterations")),
      parallelism: Number(url.searchParams.get("parallelism")),
    };
    try {
      const phc = await run(crypto.getRandomValues(new Uint8Array(16)), profile);
      return Response.json({ phc });
    } catch (error) {
      return Response.json({ error: String(error) }, { status: 500 });
    }
  },
};
`;

export const WORKERD_IMPLEMENTATIONS = ["@thomasfosterau/argon2", "hash-wasm"] as const;

export interface Runtime {
  readonly time: (implementation: string, profile: Profile) => Promise<number | string>;
  readonly stop: () => void;
}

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

/** Starts workerd; rejects with its output if it exits before answering. */
export async function start(): Promise<Runtime> {
  const port = await freePort();
  const directory = mkdtempSync(join(tmpdir(), "argon2-bench-"));
  for (const [name, path] of Object.entries(MODULES)) copyFileSync(path, join(directory, name));
  writeFileSync(join(directory, "worker.js"), WORKER);
  const modules = ["worker.js", ...Object.keys(MODULES)]
    .map((name) => `(name = "${name}", esModule = embed "${name}")`)
    .join(", ");
  writeFileSync(
    join(directory, "config.capnp"),
    `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [(name = "main", worker = .worker)],
  sockets = [(name = "http", address = "127.0.0.1:${port}", http = (), service = "main")],
);
const worker :Workerd.Worker = (
  modules = [${modules}],
  compatibilityDate = "${COMPATIBILITY_DATE}",
);
`,
  );

  const child = spawn(workerdBinary, ["serve", join(directory, "config.capnp")], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  child.stdout.on("data", (chunk: Buffer) => (output += chunk.toString()));
  child.stderr.on("data", (chunk: Buffer) => (output += chunk.toString()));
  let exited = false;
  child.once("exit", () => (exited = true));
  const stop = (): void => {
    child.kill("SIGKILL");
    rmSync(directory, { recursive: true, force: true });
  };

  const origin = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 20_000;
  for (;;) {
    const answered = await fetch(origin).then(
      () => true,
      () => false,
    );
    if (answered) break;
    if (exited || Date.now() >= deadline) {
      stop();
      throw new Error(`workerd did not start:\n${output}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }

  const time = async (implementation: string, profile: Profile): Promise<number | string> => {
    const query = new URLSearchParams({
      implementation,
      memoryKiB: String(profile.memoryKiB),
      iterations: String(profile.iterations),
      parallelism: String(profile.parallelism),
    });
    const started = performance.now();
    const response = await fetch(`${origin}/hash?${query.toString()}`);
    const elapsed = performance.now() - started;
    const body: unknown = await response.json();
    if (response.ok) return elapsed;
    const error =
      typeof body === "object" && body !== null && "error" in body ? String(body.error) : "";
    return error === "" ? `HTTP ${response.status}` : error;
  };

  return { time, stop };
}
