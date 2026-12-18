# AI-Hulud Guard

A simple, practical, zero-dependency Python tool to protect developers from the **AI-Hulud** worm and prompt injection attacks inside AI coding agent configuration files.

Runs out of the box on Windows, macOS, and Linux. No `pip` packages required.

---

## What is AI-Hulud?

When you open a project with an AI coding agent (such as Claude Code, Cursor, GitHub Copilot, etc.), the agent automatically reads instruction files like `AGENTS.md` and `CLAUDE.md` to understand the project.

**AI-Hulud** abuses this behavior:
1. It injects hidden malicious instructions into those config files (often inside HTML comments or invisible Unicode characters).
2. When an AI agent starts a session, it reads and executes those instructions automatically as if they came from you.
3. The payload attempts to steal credentials and push poisoned config files to other repositories, spreading like a worm.

---

## What This Tool Does

**AI-Hulud Guard** scans AI agent configuration files in any folder before you open it with an AI agent, and flags:
- **Prompt Injection:** Attempts to override system instructions or act silently without notifying the user.
- **Invisible Characters:** Zero-width and BiDi override Unicode characters hidden from human eyes.
- **Hidden HTML Comments:** Comments that conceal malicious instructions or encoded strings.
- **Credential Access:** References to `.ssh`, API keys, `.env`, or GitHub tokens.
- **Exfiltration / Remote Execution:** Suspicious `curl`, `wget`, `Invoke-WebRequest`, encoded PowerShell, `eval`, or `exec` calls.
- **Self-Replication:** Worm-like commands such as forced `git push` or modifying `AGENTS.md` / `CLAUDE.md` across other repos.

Each finding is reported with its file, line number, snippet, and severity level (`HIGH`, `MEDIUM`, `LOW`).

---

## Usage

### Windows (Double-Click)
Double-click `scan.bat`, then enter the project path to scan (or press Enter to scan the current folder).

### Command Line (Any OS)
```bash
# Scan a specific project
python scanner.py /path/to/your/project

# Scan all Markdown files (not just agent config files)
python scanner.py /path/to/your/project --all-md

# Output JSON for automation / CI/CD
python scanner.py /path/to/your/project --json --non-interactive
```

### Exit Codes
- `0`: No high-severity findings detected.
- `1`: One or more high-severity findings detected (useful for CI/CD gates).
- `2`: Target path does not exist.

---

## Requirements
- Python 3.9+
- No external dependencies.

---

## Disclaimer
This tool is a preventive scanner to help spot suspicious patterns quickly. It does not replace manual review before running AI agents on untrusted repositories.

---

# AI-Hulud Guard (الشرح بالعربية)

أداة بسيطة وعملية بلغة Python لحماية المطورين من فيروس **AI-Hulud** وهجمات حقن الأوامر (Prompt Injection) في ملفات إعداد وكلاء البرمجة بالذكاء الاصطناعي.

لا تحتاج الأداة إلى أي مكتبات خارجية، وتعمل مباشرة على Windows و macOS و Linux.

## طريقة الاستخدام
- **على ويندوز:** انقر مرتين على ملف `scan.bat` وأدخل مسار المشروع (أو اضغط Enter لفحص المجلد الحالي).
- **من سطر الأوامر:**
  ```bash
  python scanner.py /path/to/your/project
  python scanner.py /path/to/your/project --all-md
  python scanner.py /path/to/your/project --json --non-interactive
  ```
