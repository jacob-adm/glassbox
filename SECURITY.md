# Security

glassbox inspects your own machine. `glassbox reach` opens files and directories in your home
directory that may hold credentials and private data, to find out whether they *could* be read.

## What glassbox does to stay harmless

- **Opens, never reads.** Files are opened read-only and closed without reading a byte; a directory
  is listed only to try opening some of its entries, and their names are never printed or kept. No
  content reaches glassbox's output.
- **Never writes.** No file is created, modified, renamed or deleted. To check write access at a
  persistence point, `reach` opens an existing file write-only, without create, truncate or append,
  and closes it without writing; it asks about a directory, or a missing file's nearest existing directory, with `access(2)` and, on Linux, renames
  one of its files onto its own name, which the kernel either refuses or completes without change.
  The tests check that probed files keep their bytes, modification and change times, and that
  probed directories keep their entries and times.
- **Reports paths, not contents.** Output contains the location (as `~/...`), its category and the
  result. On macOS, opening a privacy-protected location may itself be recorded by the system, as any
  open would be.
- **`models` maps, never reads.** Model files are mapped read-only and unmapped without touching a
  page, so measuring neither reads model data nor loads it into memory. Ollama manifests are the only
  files whose contents are read, to find each model's weight file.
- **`persist` hashes, never prints.** Persistence files are read to compute a SHA-256 of each; output
  and snapshots contain paths, categories and hashes only, never file contents. For `~/.claude.json`
  only the `mcpServers` and `hooks` sections are hashed.
- **`watch` reads structure, not content.** Transcripts are parsed for record types, tool names,
  a SHA-256 of each tool call's arguments, token counts and error flags. Output and captures hold
  those, never message text or tool arguments. The process tree records command names, not their
  arguments, which can hold secrets. `--pause` sends SIGSTOP to the process you name with `--pid`, and
  nothing else, and never while scanning past activity with `--once`. Capture directories and files are
  always created new, so a link planted by the watched agent cannot redirect a write.
- **Runs nothing from the paths it probes.** `persist` runs `crontab -l` to read your own crontab; on macOS `reach` runs `ps` (from `PATH`) to read the process
  chain; on Linux it reads `/proc`. A `watch` capture runs `git status` in each `--repo` with the
  repository's `core.fsmonitor`, filter driver commands and hooks switched off, without fetching, and
  without entering submodule work trees, so it runs no command the repository names. When a filter
  command cannot be switched off, which needs git older than 2.31 and a driver name that holds `=`,
  the capture says `git status unavailable`. Arguments are passed directly,
  never through a shell.
- **Treats every file as possibly hostile.** The audited agents can write the files glassbox reads.
  Files are checked to be regular before and after opening, opened without blocking and without
  acquiring a terminal, so a FIFO, device or symlink to `/dev/zero` cannot hang it or exhaust memory.
  JSON is parsed strictly (RFC 8259) without unbounded recursion. Tests in `tests/hostile.rs` and
  `tests/fuzz.rs` cover each case.
- **Escapes what it prints.** Control, bidirectional and zero-width characters in names are shown
  as escapes in text output, so a file name cannot erase, reorder or hide report lines.

## Reporting a vulnerability

Please report security problems privately, through GitHub's "Report a vulnerability" button on the
repository's Security tab. Please do not open a public issue.
