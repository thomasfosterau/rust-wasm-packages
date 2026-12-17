/**
 * `vp run bench`: times every implementation at every profile, under Node and
 * inside workerd, checks that each verifies the others' PHC strings, and
 * writes the results to docs/benchmarks.md.
 *
 * BENCH_SAMPLES sets the timed hashes per cell (default 20); BENCH_OUTPUT
 * the file written (default docs/benchmarks.md).
 */

import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { availableParallelism, cpus, totalmem } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  implementations,
  probeWebCrypto,
  profiles,
  SALT_BYTES,
  type Implementation,
  type Profile,
} from "./cases.ts";
import type { Sample } from "./sample.ts";
import { COMPATIBILITY_DATE, start, WORKERD_IMPLEMENTATIONS, workerdBinary } from "./workerd.ts";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const samples = Number(process.env["BENCH_SAMPLES"] ?? 20);
const output = process.env["BENCH_OUTPUT"] ?? join(root, "docs", "benchmarks.md");

/** The cheap profile the cross-verification matrix hashes at; two lanes, to check those too. */
const MATRIX_PROFILE: Profile = {
  name: "matrix",
  memoryKiB: 4096,
  iterations: 2,
  parallelism: 2,
  note: "",
};

const sorted = (values: readonly number[]): number[] => values.toSorted((a, b) => a - b);

/** The nearest-rank percentile. */
function percentile(values: readonly number[], fraction: number): number {
  const ordered = sorted(values);
  const index = Math.min(ordered.length - 1, Math.max(0, Math.ceil(fraction * ordered.length) - 1));
  return ordered[index] ?? Number.NaN;
}

const ms = (value: number): string => (value >= 100 ? value.toFixed(0) : value.toFixed(1));
const mib = (kib: number): string => (kib / 1024).toFixed(0);

function log(message: string): void {
  process.stderr.write(`${message}\n`);
}

function measure(implementation: Implementation, profile: Profile): Sample {
  const stdout = execFileSync(
    process.execPath,
    ["--no-warnings", join(here, "sample.ts"), implementation.name, profile.name, String(samples)],
    { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] },
  );
  const sample: Sample = JSON.parse(stdout);
  return sample;
}

async function nodeSection(available: readonly Implementation[]): Promise<string> {
  const lines = [
    "## Node",
    "",
    `Each implementation runs in a fresh process per profile: one first hash (loading the module and growing its memory), then ${samples} timed hashes in a row. Peak RSS is the process's peak resident set size less the bare process's, so it includes the module's code as well as its working memory. p95 is the nearest-rank percentile.`,
    "",
  ];
  for (const profile of profiles) {
    lines.push(
      `### ${profile.name}: m=${profile.memoryKiB} KiB, t=${profile.iterations}, p=${profile.parallelism} (${profile.note})`,
      "",
      "| Implementation | Median | p95 | First hash | Peak RSS |",
      "| --- | ---: | ---: | ---: | ---: |",
    );
    for (const implementation of available) {
      log(`node: ${implementation.name} at ${profile.name}`);
      const sample = measure(implementation, profile);
      lines.push(
        `| ${implementation.name} | ${ms(percentile(sample.samplesMs, 0.5))} ms | ${ms(percentile(sample.samplesMs, 0.95))} ms | ${ms(sample.firstMs)} ms | ${mib(sample.peakRssDeltaKiB)} MiB |`,
      );
    }
    lines.push("");
  }
  return lines.join("\n");
}

async function workerdSection(): Promise<string> {
  const lines = [
    "## workerd",
    "",
    `Inside \`workerd\` at compatibility date ${COMPATIBILITY_DATE}, the two implementations that load there (the native ones are Node add-ons, and Workers has neither \`node:crypto\`'s argon2 nor Web Crypto's). Each figure is the client's round trip for one request that hashes once, after a warm-up request, so it includes about a millisecond of HTTP on localhost. A cell that failed says so, and the errors the Worker caught follow the table.`,
    "",
    `| Implementation | ${profiles.map((profile) => profile.name).join(" | ")} |`,
    `| --- | ${profiles.map(() => "---:").join(" | ")} |`,
  ];
  const failures = new Set<string>();
  const runtime = await start();
  try {
    for (const implementation of WORKERD_IMPLEMENTATIONS) {
      const cells: string[] = [];
      for (const profile of profiles) {
        log(`workerd: ${implementation} at ${profile.name}`);
        const warm = await runtime.time(implementation, profile);
        if (typeof warm === "string") {
          failures.add(`- ${implementation}: \`${warm}\``);
          cells.push("fails");
          continue;
        }
        const times: number[] = [];
        for (let remaining = samples; remaining > 0; remaining -= 1) {
          const elapsed = await runtime.time(implementation, profile);
          if (typeof elapsed === "number") times.push(elapsed);
        }
        cells.push(`${ms(percentile(times, 0.5))} ms (p95 ${ms(percentile(times, 0.95))})`);
      }
      lines.push(`| ${implementation} | ${cells.join(" | ")} |`);
    }
  } finally {
    runtime.stop();
  }
  lines.push("");
  if (failures.size > 0)
    lines.push("The failures, as the Worker caught them:", "", ...failures, "");
  return lines.join("\n");
}

async function matrixSection(available: readonly Implementation[]): Promise<string> {
  const password = "correct horse battery staple";
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const lines = [
    "## Cross-verification",
    "",
    `Each row's implementation hashed \`${password}\` at m=${MATRIX_PROFILE.memoryKiB} KiB, t=${MATRIX_PROFILE.iterations}, p=${MATRIX_PROFILE.parallelism} to a PHC string; each column's implementation verified it, and also checked that a wrong password fails. ✓ means both held. \`node:crypto\` and Web Crypto return raw bytes, so the benchmark encodes and parses their PHC strings itself.`,
    "",
    `| Hashed by ↓ / verified by → | ${available.map((implementation) => implementation.name).join(" | ")} |`,
    `| --- | ${available.map(() => ":---:").join(" | ")} |`,
  ];
  for (const hasher of available) {
    const phc = await hasher.hash(password, salt, MATRIX_PROFILE);
    const cells: string[] = [];
    for (const verifier of available) {
      try {
        const right = await verifier.verify(phc, password);
        const wrong = await verifier.verify(phc, `${password}!`);
        cells.push(right && !wrong ? "✓" : `✗ (${String(right)}, ${String(wrong)})`);
      } catch (error) {
        cells.push(`✗ ${String(error).replaceAll("|", "\\|")}`);
      }
    }
    lines.push(`| ${hasher.name} | ${cells.join(" | ")} |`);
  }
  lines.push("");
  return lines.join("\n");
}

function crateVersion(): string {
  const lock = readFileSync(join(root, "packages", "argon2", "Cargo.lock"), "utf8");
  const match = /\[\[package\]\]\nname = "argon2"\nversion = "([^"]+)"/u.exec(lock);
  return match?.[1] ?? "unknown";
}

async function environmentSection(available: readonly Implementation[]): Promise<string> {
  const cpu = cpus()[0]?.model ?? "unknown CPU";
  const workerd = execFileSync(workerdBinary, ["--version"], { encoding: "utf8" }).trim();
  const sources = await Promise.all(available.map((implementation) => implementation.source()));
  const skipped = implementations
    .map((implementation) => [implementation.name, implementation.unavailable()] as const)
    .filter(([, reason]) => reason !== undefined)
    .map(([name, reason]) => `- ${name}: skipped, ${reason ?? ""}`);
  return [
    "## Environment",
    "",
    `- Run on ${new Date().toISOString().slice(0, 10)}, ${process.platform} ${process.arch}, ${cpu}, ${availableParallelism()} logical CPUs, ${mib(totalmem() / 1024)} MiB of memory.`,
    `- Node ${process.version}; ${workerd}.`,
    `- The RustCrypto \`argon2\` crate ${crateVersion()} inside @thomasfosterau/argon2.`,
    ...sources.filter((source) => !source.startsWith("Node ")).map((source) => `- ${source}`),
    ...skipped,
    "",
  ].join("\n");
}

await probeWebCrypto();
const available = implementations.filter(
  (implementation) => implementation.unavailable() === undefined,
);

const document = [
  "# Benchmarks",
  "",
  "argon2id implementations compared at the OWASP Password Storage Cheat Sheet's three configurations and RFC 9106's second recommended one. `vp run bench` writes this file; the figures are one run on one machine, so compare rows within a table rather than across machines. Lower is better.",
  "",
  "@thomasfosterau/argon2 and hash-wasm are WebAssembly and compute their lanes one after another on the calling thread; the native implementations run lanes on threads, so they gain most at p=4.",
  "",
  await environmentSection(available),
  await nodeSection(available),
  await workerdSection(),
  await matrixSection(available),
].join("\n");

writeFileSync(output, document);
log(`wrote ${output}`);
