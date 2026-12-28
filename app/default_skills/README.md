# Default skills

One JSON file per skill. The file name is the key and never changes, for example `impossible-travel.json`.

| Field | Meaning |
|---|---|
| `name`, `description`, `guidance`, `technique_ids`, `sources`, `known_test` | The skill itself, checked like a skill that a team writes |
| `area` | identity, endpoint, cloud, containers, email or network. Groups the skills on the page |
| `needs` | The logs a search needs, for example "Okta system log" |

`area` and `needs` are for people. The planner never gets them.

New skills are switched off after an update. A skill that a team changed or switched on is never replaced: the page offers the new version.
