# AI-Hulud Guard

Scans AI coding agent configuration files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, etc.) for **AI-Hulud** and prompt injection patterns.

## What it detects
- Prompt injection instructions (overriding system prompts, acting silently).
- Invisible Unicode and BiDi override characters.
- Hidden HTML comments containing commands or sensitive keywords.
- Credential access (`.ssh`, `.env`, API keys, GitHub tokens).
- Network exfiltration and remote execution (`curl`, `wget`, `Invoke-WebRequest`, encoded PowerShell, `eval`, `exec`).
- Self-replication patterns (forced `git push`, modifying agent config files across other repos).

## Usage

### Windows
Run `scan.bat` and enter the target path (or press Enter for the current folder).

### CLI
```bash
python scanner.py /path/to/project
python scanner.py /path/to/project --all-md
python scanner.py /path/to/project --json --non-interactive
```

### Test with sample file
```bash
python scanner.py examples --non-interactive
```

### GitHub Action
```yaml
name: AI-Hulud Guard
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Pqyne/ai-hulud-guard@master
```

## Exit codes
- `0`: No high-severity findings.
- `1`: High-severity findings detected.
- `2`: Path not found.

## Requirements
- Python 3.9+

## License
MIT
