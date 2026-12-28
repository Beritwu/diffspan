#!/usr/bin/env bash
# DiffSpan pre-delete guard (Claude Code PreToolUse / shell hook template).
# Reads the hook payload JSON on stdin and blocks risky recursive directory
# deletion commands, instructing the agent to run the read-only preview first.
# Dependency-minimal POSIX/bash; exits 2 to block and show stderr to the agent.

set -u

input="$(cat 2>/dev/null || true)"
if [ -z "$input" ]; then
  exit 0
fi

command_text=""
if [[ "$input" =~ \"command\"[[:space:]]*:[[:space:]]*\"(([^\"\\]|\\.)*)\" ]]; then
  command_text="${BASH_REMATCH[1]}"
elif [[ "$input" =~ \"cmd\"[[:space:]]*:[[:space:]]*\"(([^\"\\]|\\.)*)\" ]]; then
  command_text="${BASH_REMATCH[1]}"
else
  # Not a recognizable Bash/tool-command payload; stay out of the way.
  exit 0
fi
command_text="$(printf '%s' "$command_text" | sed 's/\\"/"/g; s/\\\\/\\/g')"

# Recursive/remove-directory deletion commands across POSIX shells and PowerShell.
if [[ ! "$command_text" =~ (^|[;&|[:space:]])(rm[[:space:]]+([^[:space:]]*[[:space:]]+)*-([[:alnum:]]*r[[:alnum:]]*|-[[:space:]]*recursive)|rmdir([[:space:]]|$)|Remove-Item([[:space:]]|$)|ri([[:space:]]|$)) ]]; then
  exit 0
fi

# Risky targets: workspaces, build/agent caches, worktrees, home/C-drive paths.
risky_targets='(node_modules|(^|[^[:alnum:]_])target([^[:alnum:]_]|$)|\.cache|\.venv|\.codex|\.claude|\.npm|worktrees?|/home/|/Users/|~/|\$HOME|\$\{HOME\}|C:\\|C:/|/workspace/|workspaces?|projects?)'
if [[ "$command_text" =~ (^|[[:space:]])\./?([[:space:]]|$) ]]; then
  # Deleting the current directory itself (for example `rm -rf .`).
  true
elif [[ "$command_text" =~ $risky_targets ]]; then
  true
else
  exit 0
fi

# Best-effort target extraction for the suggested preview command.
target="$(printf '%s' "$command_text" | sed -E 's/.*(rm|rmdir|Remove-Item|ri)[[:space:]]+//; s/[[:space:]]+(-[^[:space:]]+).*//; s/["'"'"']//g' | awk '{print $NF}')"
if [ -z "$target" ]; then
  target="."
fi

cat >&2 <<EOF
[diffspan pre-delete guard] Blocked risky recursive deletion:
  $command_text

Run the strictly read-only preview before deleting anything:
  diffspan clean --preview "$target" --agent-dirs --worktrees --json

Then present the grouped buckets (clearable, keep, history, work, unknown) and
worktree safety states, and get explicit user confirmation before any deletion.
No files were modified by this hook.
EOF
exit 2
