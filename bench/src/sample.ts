/**
 * Times one implementation at one profile, in a process of its own so that
 * its peak RSS and its cold start are its own. Prints one JSON line.
 *
 * Usage: node sample.ts <implementation> <profile> <samples>
 */

import { performance } from "node:perf_hooks";
import { implementations, probeWebCrypto, profiles, SALT_BYTES } from "./cases.ts";

export interface Sample {
  readonly implementation: string;
  readonly profile: string;
  /** The first hash, which includes loading the module and growing its memory. */
  readonly firstMs: number;
  /** Every later hash, in order. */
  readonly samplesMs: readonly number[];
  /** Peak resident set size, less the bare process's, in KiB. */
  readonly peakRssDeltaKiB: number;
}

const [implementationName, profileName, count] = process.argv.slice(2);
const baselineKiB = process.resourceUsage().maxRSS;
await probeWebCrypto();
const implementation = implementations.find((candidate) => candidate.name === implementationName);
const profile = profiles.find((candidate) => candidate.name === profileName);
if (implementation === undefined || profile === undefined) {
  throw new Error(`unknown implementation or profile: ${implementationName} ${profileName}`);
}

const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
const time = async (): Promise<number> => {
  const started = performance.now();
  await implementation.hash("correct horse battery staple", salt, profile);
  return performance.now() - started;
};

const firstMs = await time();
const samplesMs: number[] = [];
for (let remaining = Number(count); remaining > 0; remaining -= 1) samplesMs.push(await time());

const sample: Sample = {
  implementation: implementation.name,
  profile: profile.name,
  firstMs,
  samplesMs,
  peakRssDeltaKiB: process.resourceUsage().maxRSS - baselineKiB,
};
process.stdout.write(`${JSON.stringify(sample)}\n`);
