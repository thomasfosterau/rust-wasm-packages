import { defineConfig } from "vite-plus";

export default defineConfig({
  run: {
    tasks: {
      // Writes docs/benchmarks.md. Never a gate: shared CI runners are too
      // noisy, so the Benchmarks workflow runs it on demand.
      bench: {
        // Formatted afterwards, so the committed table is what `vp check` expects.
        command: "node src/main.ts && vp fmt --write ../docs/benchmarks.md",
        dependsOn: ["@thomasfosterau/argon2#build"],
        cache: false,
      },
    },
  },
});
