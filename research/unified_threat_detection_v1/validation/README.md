# Additional public checks for H8 and H9

The [plan](PLAN.md) at `5e17b9e1` fixes these questions **after** the
[scored study](../c1/README.md). Two fresh host processes produced an
identical [receipt](receipt.json). All expected answers matched.

| Input family | Attempted and completed per run | Expected and observed |
| --- | ---: | --- |
| Four operations with every possible directed edge subset | 65,536 | 543 exact graphs, 64,993 invalid |
| Four reports of one operation with every possible attribution edge subset | 65,536 | 543 exact graphs, 64,993 invalid |
| Every binary choice string up to length three for each depth-two program | 13,275 | 2,163 exact executions, 11,112 unknown |
| Every subset of visible positions for every valid execution | 6,125 | 6,125 exact ordered lists |

One graph has two sources feeding a third vertex, which feeds a fourth.
As operation dependencies, this gives two direct links into the third
vertex and two **indirect** paths from the sources to the fourth. As
report attribution, the fourth report credits both sources. There is
only one operation, with no activity dependencies. Mixing the relations
would manufacture a causal claim from corroboration.

[The checker](check.py) compares all output fields and reports the
first differing case. It numbers vertices from zero. Bit `4*i+j` is
the edge from `i` to `j`. H9 uses the original worklist's zero-based tree
index. Bit `j` of a visibility mask keeps effect `j`. The [control tests](test_check.py)
also recover all 543 acyclic graphs from the union of forward-edge
subsets over all 24 topological orders.

Use Python 3.10 or later from a trusted repository root.

```sh
lab=research/unified_threat_detection_v1/validation
out=$(mktemp -d)
python3 -IBS "$lab/test_check.py"
python3 -IBS "$lab/check.py" > "$out/receipt.json"
cmp "$lab/receipt.json" "$out/receipt.json"
```

These are public development inputs. The graph labels, facts and times
follow one fixed construction. The visibility checks reuse the same finite
executions. Many masks produce identical lists. The observer sees no
hidden input and cannot certify the history that produced its list. No
result is added to C1, used as a holdout, or interpreted as a field rate.
