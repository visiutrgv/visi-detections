# Atomic Red Team tests

A test for [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) that
imitates what one of our rules detects. `tools/upstream_build.py` turns each folder
into a submission that an officer approves in VISI Ocelot, like the others.

`<rule>/`, named after the rule in `sigma/`:

| File | What it is |
| --- | --- |
| `pr.yml` | `title`: the pull request's title |
| `body.md` | the pull request's description, short and in your own words |
| `files/atomics/<technique>/<technique>.yaml` | the whole technique file, as it should be upstream |
| `original.yaml` | only when Atomic Red Team already has that technique file: theirs, unchanged, from before your edit |

Leave `auto_generated_guid` out of a new test; their automation adds it.

Before it is offered, run the test, its cleanup (twice) and its prerequisites on a lab VM.
Their runner, Invoke-AtomicRedTeam, makes one line of a `sh` or `bash` command: it joins the
lines with `; ` (a `prereq_command` with ` && `) and doubles every backslash except in `\;`.
So keep each loop or `if` on one line, do not end a line with `&` or `|`, and do not use
comments, blank lines, here-documents or other backslashes. The builder joins a new test the
same way and holds it back when the result is not valid shell.
