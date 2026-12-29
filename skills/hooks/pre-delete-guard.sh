#!/usr/bin/env bash
# DiffSpan pre-delete guard (Claude Code PreToolUse / shell hook template).
# Reads the hook payload JSON on stdin and blocks risky recursive directory
# deletion commands, instructing the agent to run the read-only preview first.
# Dependency-minimal POSIX/bash; exits 2 to block and show stderr to the agent.
#
# This hook is a BEST-EFFORT shell guard template, not a hard security
# boundary: it only pattern-matches command text and can be bypassed by
# obfuscated or non-shell tooling. The real write gates are DiffSpan's
# `--confirm` flag, confirmation tokens, and the MCP `allowed_roots` allowlist;
# this template only nudges agents toward `diffspan clean --preview` before a
# destructive command.

set -u
shopt -s nocasematch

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
# Decode JSON string escapes (quote, backslash, tab, CR, newline) so
# obfuscated commands such as a tab-separated rm or a leading backslash cannot
# bypass matching.
unescape_json() {
  local s="$1"
  local n=${#s}
  local i=0
  local out=""
  local ch next
  while [ "$i" -lt "$n" ]; do
    ch="${s:i:1}"
    if [ "$ch" = "\\" ] && [ $((i + 1)) -lt "$n" ]; then
      next="${s:i+1:1}"
      case "$next" in
        '"') out+='"' ;;
        \\) out+="\\" ;;
        t) out+=$'\t' ;;
        r) out+=$'\r' ;;
        n) out+=$'\n' ;;
        *) out+="$ch$next" ;;
      esac
      i=$((i + 2))
    else
      out+="$ch"
      i=$((i + 1))
    fi
  done
  printf '%s' "$out"
}
command_text="$(unescape_json "$command_text")"

# Recursive/remove-directory deletion commands across POSIX shells, PowerShell, and cmd.
delete_re='(^|[;&|[:space:]/"'"'"']|\\)(["'"'"']?)([^[:space:];&|"'"'"']*/)?(rm["'"'"']?[[:space:]]+([^[:space:]]*[[:space:]]+)*(-[[:alnum:]]*r[[:alnum:]]*|--recursive)|rmdir["'"'"']?([[:space:]]|$)|remove-item["'"'"']?([[:space:]]|$)|ri["'"'"']?([[:space:]]|$)|rd["'"'"']?([[:space:]]|$)|del["'"'"']?([[:space:]]|$)|erase["'"'"']?([[:space:]]|$))'
if [[ ! "$command_text" =~ $delete_re ]]; then
  exit 0
fi

# Character-loop tokenizer: extracts the first non-option target path intact,
# preserving spaces and backslashes inside matching single/double quotes.
extract_target() {
  local rest="$1"
  local n=${#rest}
  local i=0
  local tok ch quote
  local expect_path=0

  while [ "$i" -lt "$n" ]; do
    ch="${rest:i:1}"
    if [[ "$ch" == [[:space:]] ]]; then
      i=$((i + 1))
      continue
    fi

    tok=""
    if [[ "$ch" == '"' || "$ch" == "'" ]]; then
      quote="$ch"
      i=$((i + 1))
      while [ "$i" -lt "$n" ]; do
        ch="${rest:i:1}"
        if [[ "$ch" == "$quote" ]]; then
          i=$((i + 1))
          break
        fi
        tok+="$ch"
        i=$((i + 1))
      done
    else
      while [ "$i" -lt "$n" ]; do
        ch="${rest:i:1}"
        if [[ "$ch" == [[:space:]] ]]; then
          break
        fi
        tok+="$ch"
        i=$((i + 1))
      done
    fi

    if [ -z "$tok" ]; then
      if [ "$expect_path" -eq 1 ]; then
        printf '%s' "."
        return
      fi
      continue
    fi

    if [ "$expect_path" -eq 1 ]; then
      printf '%s' "$tok"
      return
    fi

    if [[ "$tok" == "-Path" || "$tok" == "-LiteralPath" || "$tok" == "--path" || "$tok" == "--literal-path" ]]; then
      expect_path=1
      continue
    fi

    if [[ "$tok" == -* ]]; then
      continue
    fi
    if [[ "$tok" =~ ^/[sqf]$ ]]; then
      continue
    fi

    printf '%s' "$tok"
    return
  done

  printf '%s' "."
}

# Remove the matched deletion command, then tokenize the remaining arguments.
remainder="${command_text#*"${BASH_REMATCH[0]}"}"
target="$(extract_target "$remainder")"
if [ -z "$target" ]; then
  target="."
fi

# Risky targets: workspaces, build/agent caches, worktrees, home/C-drive paths.
risky_targets='(node_modules|(^|[^[:alnum:]_])target([^[:alnum:]_]|$)|\.cache|\.venv|\.codex|\.claude|\.npm|worktrees?|/home/|/Users/|~/|\$HOME|\$\{HOME\}|C:\\|C:/|/workspace/|workspaces?|projects?)'
if [ "$target" = "." ] || [ "$target" = "./" ] || [[ "$command_text" =~ $risky_targets ]] || [[ "$command_text" =~ (^|[[:space:]])\./?([[:space:]]|$) ]]; then
  true
else
  exit 0
fi

# Shell-quote the target so the suggested preview command is safe to copy and
# run; prefer bash `%q`, with a single-quote fallback for older shells.
quoted_target=""
if ! printf -v quoted_target '%q' "$target" 2>/dev/null; then
  escaped_target="$(printf '%s' "$target" | sed "s/'/'\\\\''/g")"
  quoted_target="'$escaped_target'"
fi

cat >&2 <<EOF
[diffspan pre-delete guard] Blocked risky recursive deletion:
  $command_text

Run the strictly read-only preview before deleting anything:
  diffspan clean --preview $quoted_target --agent-dirs --worktrees --json

Then present the grouped buckets (clearable, keep, history, work, unknown) and
worktree safety states, and get explicit user confirmation before any deletion.
No files were modified by this hook.
EOF
exit 2
