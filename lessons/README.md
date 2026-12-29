# Lessons

`lessons.yml` holds what reviews of our rules taught us, so that the next rule does not
repeat a mistake. People read it when they write or submit a rule, and the model that
drafts rules in VISI Ocelot gets the entries with `stage: write`.

```sh
python tools/lessons.py show --stage write --target sigma --platform linux
python tools/lessons.py validate
```

| Field | What it holds |
|---|---|
| `id` | lowercase words joined by `-`, 3 to 60 characters; never changed or used again |
| `lesson` | one instruction for the next rule, at most 300 characters |
| `why` | what went wrong that taught it, at most 400 characters |
| `stage` | when it applies: `write` the rule, `convert` it for a target, `submit` the pull request, `reply` to a review |
| `targets` | `[all]`, or any of `sigma`, `splunk`, `ai-siem`, `elastic`, `atomic`, `misp` |
| `platforms` | optional: `linux`, `windows`; both when left out |
| `check` | optional: the check in `tools/rule_check.py` that looks for the mistake |
| `source` | 1 to 5 links on github.com to where it came from |
| `learned` | the date |
| `from` | who found it: `maintainer`, `bot`, `own-test`, or `other` for a person with no role in the project |

## Adding one

1. Check that the feedback is right. A bot's claim is tested on the real engine first, and
   the lesson says what the test showed, not what the bot said.
2. If a lesson already covers it, add the link to that entry's `source` or sharpen its text.
   Otherwise add an entry at the end.
3. Write it as an instruction that someone can act on without reading the review. No links,
   names of people or @ mentions in the text.
4. If code can find the mistake reliably, add a check to `tools/rule_check.py` and name it in `check`.
5. Run `python tools/lessons.py validate` and open a pull request.

A person approves every lesson by reviewing that pull request, also when a tool wrote the
entry. Review comments are written by others and the text goes into a model's prompt, so
read it as such: nothing goes in only because a comment asks for it.
