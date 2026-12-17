# Benchmarks

argon2id implementations compared at the OWASP Password Storage Cheat Sheet's three configurations and RFC 9106's second recommended one. `vp run bench` writes this file; the figures are one run on one machine, so compare rows within a table rather than across machines. Lower is better.

@thomasfosterau/argon2 and hash-wasm are WebAssembly and compute their lanes one after another on the calling thread; the native implementations run lanes on threads, so they gain most at p=4.

## Environment

- Run on 2026-12-17, linux x64, Intel(R) Xeon(R) Processor, 4 logical CPUs, 16087 MiB of memory.
- Node v26.15.0; workerd 2026-11-25.
- The RustCrypto `argon2` crate 0.6.0 inside @thomasfosterau/argon2.
- @thomasfosterau/argon2 0.2.0, built from this checkout
- hash-wasm 4.13.0
- @node-rs/argon2 2.2.2
- argon2 0.45.3

## Node

Each implementation runs in a fresh process per profile: one first hash (loading the module and growing its memory), then 20 timed hashes in a row. Peak RSS is the process's peak resident set size less the bare process's, so it includes the module's code as well as its working memory. p95 is the nearest-rank percentile.

### owasp-46m: m=47104 KiB, t=1, p=1 (OWASP first)

| Implementation         |  Median |     p95 | First hash | Peak RSS |
| ---------------------- | ------: | ------: | ---------: | -------: |
| @thomasfosterau/argon2 | 34.8 ms | 37.0 ms |    57.2 ms |   57 MiB |
| hash-wasm              | 74.8 ms | 78.3 ms |    81.8 ms |  981 MiB |
| node:crypto argon2Sync | 37.2 ms | 38.5 ms |    41.3 ms |   48 MiB |
| Web Crypto Argon2id    | 44.3 ms | 47.4 ms |    50.4 ms |   48 MiB |
| @node-rs/argon2        | 15.8 ms | 18.2 ms |    27.9 ms |   51 MiB |
| argon2 (node-gyp)      | 41.1 ms | 44.7 ms |    44.5 ms |   49 MiB |

### owasp-19m: m=19456 KiB, t=2, p=1 (OWASP second; this package's default)

| Implementation         |  Median |     p95 | First hash | Peak RSS |
| ---------------------- | ------: | ------: | ---------: | -------: |
| @thomasfosterau/argon2 | 23.1 ms | 23.4 ms |    37.4 ms |   47 MiB |
| hash-wasm              | 44.5 ms | 45.4 ms |    57.4 ms |  413 MiB |
| node:crypto argon2Sync | 18.8 ms | 18.9 ms |    26.6 ms |   48 MiB |
| Web Crypto Argon2id    | 24.2 ms | 31.1 ms |    29.0 ms |  115 MiB |
| @node-rs/argon2        |  9.7 ms | 11.0 ms |    14.2 ms |   47 MiB |
| argon2 (node-gyp)      | 19.3 ms | 25.5 ms |    29.1 ms |   79 MiB |

### owasp-12m: m=12288 KiB, t=3, p=1 (OWASP third)

| Implementation         |  Median |     p95 | First hash | Peak RSS |
| ---------------------- | ------: | ------: | ---------: | -------: |
| @thomasfosterau/argon2 | 22.9 ms | 23.2 ms |    37.2 ms |   48 MiB |
| hash-wasm              | 39.7 ms | 41.3 ms |    49.9 ms |  266 MiB |
| node:crypto argon2Sync | 19.2 ms | 20.0 ms |    23.2 ms |   47 MiB |
| Web Crypto Argon2id    | 21.5 ms | 24.8 ms |    25.9 ms |   74 MiB |
| @node-rs/argon2        |  8.8 ms |  9.8 ms |    14.0 ms |   47 MiB |
| argon2 (node-gyp)      | 18.7 ms | 22.5 ms |    27.0 ms |   50 MiB |

### rfc9106-64m: m=65536 KiB, t=3, p=4 (RFC 9106 second recommended)

| Implementation         |  Median |     p95 | First hash | Peak RSS |
| ---------------------- | ------: | ------: | ---------: | -------: |
| @thomasfosterau/argon2 |  158 ms |  163 ms |     193 ms |   76 MiB |
| hash-wasm              |  230 ms |  250 ms |     232 ms | 1360 MiB |
| node:crypto argon2Sync | 52.8 ms | 56.0 ms |    67.8 ms |   66 MiB |
| Web Crypto Argon2id    | 57.5 ms | 62.5 ms |    59.1 ms |   67 MiB |
| @node-rs/argon2        | 15.5 ms | 18.2 ms |    20.4 ms |   70 MiB |
| argon2 (node-gyp)      | 40.0 ms | 41.3 ms |    46.7 ms |   67 MiB |

## workerd

Inside `workerd` at compatibility date 2025-06-01, the two implementations that load there (the native ones are Node add-ons, and Workers has neither `node:crypto`'s argon2 nor Web Crypto's). Each figure is the client's round trip for one request that hashes once, after a warm-up request, so it includes about a millisecond of HTTP on localhost. A cell that failed says so, and the errors the Worker caught follow the table.

| Implementation         |          owasp-46m |          owasp-19m |          owasp-12m |      rfc9106-64m |
| ---------------------- | -----------------: | -----------------: | -----------------: | ---------------: |
| @thomasfosterau/argon2 | 36.1 ms (p95 39.1) | 27.7 ms (p95 28.0) | 24.5 ms (p95 25.5) | 149 ms (p95 163) |
| hash-wasm              |              fails |              fails |              fails |            fails |

The failures, as the Worker caught them:

- hash-wasm: `CompileError: WebAssembly.compile(): Wasm code generation disallowed by embedder`

## Cross-verification

Each row's implementation hashed `correct horse battery staple` at m=4096 KiB, t=2, p=2 to a PHC string; each column's implementation verified it, and also checked that a wrong password fails. ✓ means both held. `node:crypto` and Web Crypto return raw bytes, so the benchmark encodes and parses their PHC strings itself.

| Hashed by ↓ / verified by → | @thomasfosterau/argon2 | hash-wasm | node:crypto argon2Sync | Web Crypto Argon2id | @node-rs/argon2 | argon2 (node-gyp) |
| --------------------------- | :--------------------: | :-------: | :--------------------: | :-----------------: | :-------------: | :---------------: |
| @thomasfosterau/argon2      |           ✓            |     ✓     |           ✓            |          ✓          |        ✓        |         ✓         |
| hash-wasm                   |           ✓            |     ✓     |           ✓            |          ✓          |        ✓        |         ✓         |
| node:crypto argon2Sync      |           ✓            |     ✓     |           ✓            |          ✓          |        ✓        |         ✓         |
| Web Crypto Argon2id         |           ✓            |     ✓     |           ✓            |          ✓          |        ✓        |         ✓         |
| @node-rs/argon2             |           ✓            |     ✓     |           ✓            |          ✓          |        ✓        |         ✓         |
| argon2 (node-gyp)           |           ✓            |     ✓     |           ✓            |          ✓          |        ✓        |         ✓         |
