# DiffSpan Agent Skills & Copy-Paste Setup

Ready-to-use companion skills, MCP/CLI snippets, and a pre-delete guard hook.
All DiffSpan storage, cleanup preview, comparison, investigation, and draft
tools are strictly read-only (the `ds-gateway` write tools live behind explicit
host approval and are not needed for these skills).

| Skill / file | Use when |
| --- | --- |
| `diffspan-storage-cleanup/SKILL.md` | Disk-space analysis, C-drive/home cleanup, `~/.codex`/`~/.claude`/agent caches, `node_modules`/`target`/build artifacts, duplicates, worktrees, app residuals |
| `diffspan-verify/SKILL.md` | Excel/CSV/PDF/Word/config comparisons, stale values/missed edits, multi-draft uniqueness before deletion |
| `hooks/pre-delete-guard.sh` | Claude Code `PreToolUse` (Bash) or shell guard blocking risky recursive deletes until a read-only preview runs |
| `hooks/claude-code-settings.example.json` | Copy-paste Claude Code hook configuration |

## One-Line MCP Server Commands

The server default profile is `high-leverage-5` when `--state-dir` is set
(10 tools: `diffspan_diff`, `diffspan_investigate`, `diffspan_drafts`,
`diffspan_storage`, `diffspan_cleanup`, `diffspan_dup`, `diffspan_search`,
`diffspan_outbound_check`, `diffspan_canvas_render`,
`diffspan_canvas_read_annotations`; zero write/delete tools in the default
profile) and `legacy` without `--state-dir`. `--profile` and `--tool-profile`
are equivalent aliases; passing both together exits `2`. `diffspan_quarantine`
and `diffspan_restore` are opt-in only under `full` or `ds-gateway` and
require explicit confirmation.

```sh
# Claude Code
claude mcp add diffspan -- diffspan mcp --root "$PWD" --state-dir "$HOME/.diffspan" --tool-profile high-leverage-5

# Codex
codex mcp add diffspan -- diffspan mcp --root "$PWD" --state-dir "$HOME/.diffspan" --tool-profile high-leverage-5

# Pi
pi mcp add diffspan -- diffspan mcp --root "$PWD" --state-dir "$HOME/.diffspan" --tool-profile high-leverage-5
```

For Cursor, use the JSON block below in `~/.cursor/mcp.json` or a project
`.cursor/mcp.json`.

### Claude Code (`~/.claude.json` or `.mcp.json`)

```json
{
  "mcpServers": {
    "diffspan": {
      "command": "diffspan",
      "args": ["mcp", "--root", "/absolute/path/to/workspace", "--state-dir", "/absolute/path/to/.diffspan", "--tool-profile", "high-leverage-5"]
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.diffspan]
command = "diffspan"
args = ["mcp", "--root", "/absolute/path/to/workspace", "--state-dir", "/absolute/path/to/.diffspan", "--tool-profile", "high-leverage-5"]
```

### Cursor (`~/.cursor/mcp.json` or `.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "diffspan": {
      "command": "diffspan",
      "args": ["mcp", "--root", "/absolute/path/to/workspace", "--state-dir", "/absolute/path/to/.diffspan", "--tool-profile", "high-leverage-5"]
    }
  }
}
```

### Pi (`~/.pi/agent/mcp.json` or trusted project `.pi/mcp.json`)

```json
{
  "$schema": "https://pi.dev/schemas/mcp.schema.json",
  "mcpServers": {
    "diffspan": {
      "command": "diffspan",
      "args": ["mcp", "--root", "/absolute/path/to/workspace", "--state-dir", "/absolute/path/to/.diffspan", "--tool-profile", "high-leverage-5"]
    }
  }
}
```

Use absolute paths for `--root` and `--state-dir` (or repeat `--root` for
multiple authorized workspaces). Requests outside those roots are rejected.

## CLI Fallbacks

```sh
# Read-only storage scan, cleanup preview, and duplicate discovery
diffspan storage . --agent-dirs --worktrees --residuals --json
diffspan clean --preview . --agent-dirs --worktrees --residuals --json
diffspan dup . --json

# Read-only comparisons and draft analysis
diffspan left.xlsx right.xlsx --format xlsx --json
diffspan left.csv right.csv --format csv --key id --tol score=0.05 --json
diffspan left.pdf right.pdf --format document --json
diffspan drafts draft_v1.md draft_v2.md --root . --json

# Authorized workspace search and outbound leak check
diffspan search "stale value" --state-dir "$HOME/.diffspan" --json
diffspan outbound scan ./report.md ./deck.pdf --json

# Reversible backup / quarantine (list and preview are read-only)
diffspan backup list --state-dir "$HOME/.diffspan" --json
diffspan restore preview --state-dir "$HOME/.diffspan" --json
diffspan quarantine list --root . --state-dir "$HOME/.diffspan" --json
```

`diffspan clean` without `--preview` is refused and modifies nothing.
`diffspan quarantine stage` / `restore` / `purge` require explicit user
confirmation (`--confirm`, and `--token` for purge).

## Rule Snippets (paste into project rules / AGENTS.md / CLAUDE.md)

```text
- Before disk-space analysis or any deletion (C-drive/home, ~/.codex, ~/.claude,
  node_modules, target, .cache, .venv, duplicates, worktrees, app residuals),
  call `diffspan_storage` then `diffspan_cleanup` with mode "preview" first.
  Present clearable/keep/history/work/unknown buckets and worktree safety state,
  and require explicit user confirmation before deleting anything.
- Before treating files as exact duplicates, call `diffspan_dup` (distinguishes
  hardlink aliases from reclaimable copies and excludes credentials).
- Before comparing Excel/CSV/PDF/Word/config/text files, call `diffspan_diff`.
- Before searching for stale values or missed edits, call `diffspan_investigate`
  or `diffspan_search` for authorized workspace FTS5 search.
- Before deleting or merging competing drafts, call `diffspan_drafts` and never
  delete blocked drafts.
- Before sharing or sending files outside the workspace, call
  `diffspan_outbound_check` to detect leaked secrets and hidden content.
```

## Enable the Pre-Delete Guard Hook

1. Make the template executable (once after copying the repo):
   ```sh
   chmod +x skills/hooks/pre-delete-guard.sh
   ```
2. Merge `skills/hooks/claude-code-settings.example.json` into
   `.claude/settings.local.json` (or `~/.claude/settings.json`). The example
   resolves the script from `$CLAUDE_PROJECT_DIR`; replace the command with an
   absolute path if your hook runs outside a project directory.
3. The hook receives Claude Code's Bash tool payload JSON on stdin. When it
   detects risky recursive deletion (`rm -rf`, `rm -r`, `rmdir`,
   `Remove-Item -Recurse`) targeting workspaces, `node_modules`, `target`,
   `.cache`, `.venv`, `.codex`, `.claude`, worktrees, or home/C-drive paths, it
   exits `2` to block the call and tells the agent to run
   `diffspan clean --preview <path> --agent-dirs --worktrees --json` first.

For plain shells without a hook host, wrap risky commands with the script, for
example:

```sh
printf '{"tool_input":{"command":"rm -rf node_modules"}}' | skills/hooks/pre-delete-guard.sh
```
