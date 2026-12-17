---
"@thomasfosterau/argon2": patch
---

Nothing derived from the password now outlives a call in the module's memory. argon2 freed its working memory without wiping it, and its first blocks are enough to recompute a digest without the password; the module's allocator now zeroes everything it frees. The Blake2b hasher's buffer is wiped too, and each call overwrites the stack its work used.
