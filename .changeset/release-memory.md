---
"@thomasfosterau/argon2": minor
---

The module gives grown memory back. After a call that leaves its memory larger than a high-water mark (38912 KiB by default, twice the default profile), the instance is dropped, its memory wiped, and the next call runs on a fresh, small instance, which costs that call about 0.6 ms. `setMemoryHighWaterMark(kib)` moves the mark (`Infinity` turns it off), and `release()` gives the memory back at once.
