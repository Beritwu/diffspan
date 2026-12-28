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
(7 tools: `diffspan_diff`, `diffspan_investigate`, `diffspan_drafts`,
`diffspan_storage`, `diffspan_cleanup`, `diffspan_canvas_render`,
`diffspan_canvas_read_annotations`) and `legacy` without `--state-dir`.
`--profile` is accepted as an alias of `--tool-profile`.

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
# Read-only storage scan and cleanup preview
diffspan storage . --agent-dirs --worktrees --residuals --json
diffspan clean --preview . --agent-dirs --worktrees --residuals --json

# Read-only comparisons
diffspan left.xlsx right.xlsx --format xlsx --json
diffspan left.csv right.csv --format csv --key id --tol score=0.05 --json
diffspan left.pdf right.pdf --format document --json
```

`diffspan clean` without `--preview` is refused and modifies nothing.

## Rule Snippets (paste into project rules / AGENTS.md / CLAUDE.md)

```text
- Before disk-space analysis or any deletion (C-drive/home, ~/.codex, ~/.claude,
  node_modules, target, .cache, .venv, duplicates, worktrees, app residuals),
  call `diffspan_storage` then `diffspan_cleanup` with mode "preview" first.
  Present clearable/keep/history/work/unknown buckets and worktree safety state,
  and require explicit user confirmation before deleting anything.
- Before comparing Excel/CSV/PDF/Word/config/text files, call `diffspan_diff`.
- Before searching for stale values or missed edits, call `diffspan_investigate`.
- Before deleting or merging competing drafts, call `diffspan_drafts` and never
  delete blocked drafts.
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
