# Bounded semantic summaries

Code Reason adds a small set of labeled DFG edges after CPG construction. A taint trace identifies each added edge with `provenance: "code_reason_summary"` and one of these labels:

| Label | Modeled flow | Boundary |
| --- | --- | --- |
| `code-reason:python-list-append` | The argument of `list.append(value)` may flow to later references to that local list. | Same function and file; stops after `clear`, `pop`, `remove`, or a direct reassignment. Skips an append with more than 100 later references. |
| `code-reason:java-local-list-index` | An element added to an initially empty local `ArrayList` or `LinkedList` may flow to `get(index)` at a constant index. | Direct `add`, `remove(index)`, `clear`, and `get(index)` calls in one lexical block, in source order. Stops after reassignment, a direct pass to another call, or an unsupported operation; skips lists with more than 100 operations. |
| `code-reason:python-configparser-key` | A value passed to `ConfigParser.set(section, key, value)` may flow to a later `get(section, key)` on the same local parser. | Directly constructed parser, literal section and key, same function and file. Tracks `remove_option`, `remove_section`, and `clear`; stops on unsupported calls or reassignment and skips more than 100 operations. |

These are may-flow summaries. They do not establish that a branch executes, that an alias still points to the same object, or that an unmodeled library operation preserves a value. `reason_analyze_project` reports edges added and budget or unsupported-operation counts for each summary. A zero edge count can mean the source did not match a supported pattern. Inspect the trace and source before using a finding as a security conclusion.
