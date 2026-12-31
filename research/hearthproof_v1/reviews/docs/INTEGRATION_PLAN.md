# Documentation checks across the integrated branch

31 December 2026 UTC · Follow-up after the [inventory comparison](INVENTORY_PLAN.md)
and [cleanup](inventory-law4/retention-66a5c76e.md). The repository's
original cold and warm test has already passed once at each of the
cleanup and governance revisions. This is a confirmation run.

Compare `6041cee670ec769768b95f9844b3054f9e5d0e89` and
`71fc4e45e758499505bcd88535f0d87059df44be` in clean checkouts.
This estimates the combined change, including the additional tests and
documentation. Use the [same protocol](measure.py) with those two
revision IDs. Bind each prior record to the runner used to capture it.

Run the check in isolation from our other benchmarks, on the same two
logical CPUs as the inventory comparison. Use separate empty caches,
one uncached run and one fill per revision. Alternate AB and BA for
six blocks with three fresh processes per revision in each block.
Report each block, the median of the six medians, CPU time, and the
number of blocks within 500 ms. Keep misses and any timeouts. Require
unchanged graphs and stable warm caches. Run the unmodified repository
test again with ordinary scheduling during the full suites. A pass here
cannot establish performance under all loads.

The integration runner SHA-256 is
`b3c475b4cf6127349ff4d3138f1006cfce1cea4b5ccaf38e408c69b4c0c8a740`.
