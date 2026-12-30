# Skills on the agent's host

The CI gate ([skill-scan.md](skill-scan.md)) stops a changed skill from being merged. It says nothing about the copy on the machine where the agent runs, which an update, another tool or the agent itself can change. `tokenfuse skill-verify` asks that question right before a skill is loaded:

```bash
tokenfuse skill-verify ~/.claude/skills/report --lock ~/.config/tokenfuse/skills.lock.json
```

It takes the digest of the folder and compares it with the pin. It exits 0 only for a skill that is pinned and covered whole. It exits 1 for one that changed (the paths are named), that is not in the lock, or that reaches a `.git` or a link out, and 2 when there is no answer. It does not scan.

Keep the lock where the agent cannot write. An agent that can change a skill and its pin can pass any check.

## A Claude Code hook

Two events load a skill: the model calls the `Skill` tool, and a person types `/name`. The second does not go through the first, so both need the hook. In Claude Code only exit code 2 blocks, and any other failure lets the action go on. The script therefore turns every failure into 2, a missing `jq` or `tokenfuse` included.

`/usr/local/lib/agent-hooks/verify-skill.sh`, owned by root:

```bash
#!/usr/bin/env bash
# Refuses a skill that is not exactly what was pinned. Exit 2 is what blocks.
set -uo pipefail
lock=/etc/tokenfuse/skills.lock.json

refuse() {
  echo "skill refused: $1" >&2
  exit 2
}

name=$(jq -er '.tool_input.skill // .command_name') || refuse "the hook input names no skill"
case "$name" in
  "" | .* | */* | *:*) refuse "only skills of the user and the project are pinned here" ;;
esac

found=0
for root in "${CLAUDE_PROJECT_DIR:-.}/.claude/skills" "$HOME/.claude/skills"; do
  if [ -e "$root/$name" ]; then
    found=1
    tokenfuse skill-verify "$root/$name" --lock "$lock" >&2 || refuse "$name is not the pinned one"
  fi
done
[ "$found" = 1 ] || refuse "no folder of that name"
```

In the settings (managed settings, so that a project cannot take it out):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Skill",
        "hooks": [{ "type": "command", "command": "/usr/local/lib/agent-hooks/verify-skill.sh" }]
      }
    ],
    "UserPromptExpansion": [
      {
        "matcher": "",
        "hooks": [{ "type": "command", "command": "/usr/local/lib/agent-hooks/verify-skill.sh" }]
      }
    ]
  }
}
```

As written it refuses the skills of plugins, custom commands that are no skill folder, and every other `/name` the second event is raised for. Pin those by their own path, or give the second event a matcher with the names of your skills.

A hook that runs out of its time does not block. The digest of a skill of the usual size takes milliseconds; keep large files out of skills, and leave the `timeout` of the hook at its default.

The id of a skill is the name of its folder. A skill that is the root of its own repository has the name of the checkout as its id in CI and the name of the installed folder here, so pin it in each place under the name it has there.

The answer is of the moment it is given: a skill that is changed between the check and the load, or a script of it that is changed later in the session, is another reading. A folder the agent cannot write closes that gap.

The names and descriptions of all skills are read when a session starts, before any of this. A `skill-scan --require-pinned` over the folder in a `SessionStart` hook reports on those.

## A person decides

A hook can also ask [wardryx](https://github.com/TAIPANBOX/wardryx): it sends the state as the signal `skill.pin` to `/v1/decide`, and a `hold_if_signal` policy holds the load for a person. The gateway itself refuses no skill, because in a request to a model the loading of a skill cannot be told from other text.
