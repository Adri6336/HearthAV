# Law 4 addendum on cache retention

31 December 2026 UTC · **ACCEPT** for the retention change from
`341baea93e7ba61e78e5afd62b03e93d4d65b911` to
`66a5c76e5af889e8c03c88b2c92c947e5c12f30b`.

I reused the unchanged inventory worker and cases in isolated Git exports.
After creating its usual baseline seed, run the worker in `after` mode for
each revision. All six output digests agreed across revisions and cache
modes. Applying the worker’s `signature` to the ordered list of
`outputs_sha256` values gave
`f32f17b40ed1100d96fbdb33823845789f2fe2f5dd1e8e59425e84e0b43e27a3`.
The previous inactive unit counts of 1 after moving, 1 after editing and
2 after removal all fell to zero. Other than these counts and the three
corresponding cache digests, the worker results were identical.

Starting with the repaired fixture’s 57 saved entries, I added a service,
a Rust IPC client, a Python module with two referenced symbols and a
referenced test module. I ran trust, ABI and audit-flow collection and
reloaded the cache after each step. Filling, repeating, moving the first
three files, repeating, dropping the Python code references while retaining
the file, deleting those three files and clearing the test reference left
**4, 4, 4, 4, 3, 1, 0** additional keys respectively. Each step matched
uncached output. Both warm repeats had 22 hits and no misses. All 57
original records matched exactly at the end. No timings or product runs
were involved.
