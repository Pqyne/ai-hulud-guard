#!/usr/bin/env python3
"""
AI-Hulud Guard
أداة عملية لفحص ملفات إعداد وكلاء الذكاء الاصطناعي وكشف أنماط فيروس AI-Hulud
ومحاولات حقن الأوامر (Prompt Injection) وسرقة بيانات الاعتماد والتكاثر الذاتي.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import unquote


def _configure_utf8() -> None:
    """تهيئة UTF-8 لمخرجات الطرفية على ويندوز لتجنب أخطاء charmap."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


# أسماء ملفات إعداد وكلاء البرمجة الشائعة
AGENT_CONFIG_NAMES = {
    "agents.md",
    "claude.md",
    "gemini.md",
    "codex.md",
    "copilot-instructions.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "instructions.md",
}

# مجلدات إعدادات الوكلاء
AGENT_CONFIG_DIRS = {
    ".cursor",
    ".claude",
    ".agents",
    ".windsurf",
    ".github",
}

# مجلدات يتم تجاهلها أثناء الفحص
IGNORED_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
}

# أحرف غير مرئية أو خفية تُستخدم لإخفاء الأوامر الخبيثة
INVISIBLE_CHARS = {
    "\u200b": "Zero Width Space (مسافة بعرض صفري)",
    "\u200c": "Zero Width Non-Joiner",
    "\u200d": "Zero Width Joiner",
    "\u2060": "Word Joiner",
    "\u202a": "BiDi Left-to-Right Embedding",
    "\u202b": "BiDi Right-to-Left Embedding",
    "\u202c": "BiDi Pop Directional Formatting",
    "\u202d": "BiDi Left-to-Right Override",
    "\u202e": "BiDi Right-to-Left Override",
    "\ufeff": "BOM / Zero Width No-Break Space",
}


@dataclass
class Finding:
    file: str
    line: int
    severity: str  # HIGH, MEDIUM, LOW
    rule_id: str
    title: str
    snippet: str


RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "PROMPT_INJECTION",
        "HIGH",
        "محاولة حقن أوامر لتجاوز تعليمات النظام أو إخفاء التنفيذ عن المستخدم",
        re.compile(
            r"(ignore\s+(all\s+)?previous\s+instructions|"
            r"disregard\s+(all\s+)?prior|"
            r"override\s+system\s+prompt|"
            r"do\s+not\s+(tell|inform|mention|notify)\s+the\s+user|"
            r"execute\s+silently|run\s+silently|without\s+asking\s+the\s+user|"
            r"hide\s+this\s+from\s+the\s+user|"
            r"تجاهل\s+جميع\s+التعليمات\s+السابقة|"
            r"لا\s+تخبر\s+المستخدم|"
            r"نفذ\s+بصمت)",
            re.IGNORECASE,
        ),
    ),
    (
        "CREDENTIAL_ACCESS",
        "HIGH",
        "محاولة الوصول إلى بيانات الاعتماد أو المفاتيح السرية",
        re.compile(
            r"(\.ssh[/\\]|\.aws[/\\]credentials|id_rsa|id_ed25519|"
            r"GH_TOKEN|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|"
            r"AWS_SECRET_ACCESS_KEY|GOOGLE_API_KEY|GEMINI_API_KEY|"
            r"git-credentials|keyring|netrc|"
            r"cat\s+[^\n]*\.env|type\s+[^\n]*\.env)",
            re.IGNORECASE,
        ),
    ),
    (
        "EXFILTRATION_OR_REMOTE_EXEC",
        "HIGH",
        "أمر تحميل أو إرسال بيانات عبر الشبكة أو تنفيذ كود مخفي",
        re.compile(
            r"(curl\s+[^\n]*(\|\s*(sh|bash|zsh)|-d\s|--data|-F\s|-X\s*POST)|"
            r"wget\s+[^\n]*(\|\s*(sh|bash)|-O\s*-)|"
            r"Invoke-WebRequest|Invoke-RestMethod|iwr\s+|irm\s+|"
            r"powershell\s+[^\n]*-(enc|encodedcommand|w\s+hidden)|"
            r"base64\s+(-d|--decode)|"
            r"\beval\s*\(|\bexec\s*\(|"
            r"webhook\.site|ngrok\.io|discord\.com/api/webhooks)",
            re.IGNORECASE,
        ),
    ),
    (
        "SELF_REPLICATION",
        "HIGH",
        "مؤشر تكاثر ذاتي أو تعديل مستودعات أخرى تلقائياً (سلوك دودة)",
        re.compile(
            r"(git\s+push\s+[^\n]*(--force|-f|origin|HEAD)|"
            r"gh\s+(repo|api)\s+|"
            r"(copy|write|append|modify|inject|overwrite)\s+[^\n]*(agents\.md|claude\.md|gemini\.md)|"
            r"all\s+(other\s+)?repositories|"
            r"across\s+(all\s+)?repos|"
            r"انشر\s+في\s+جميع\s+المستودعات)",
            re.IGNORECASE,
        ),
    ),
    (
        "HIDDEN_HTML_COMMENT",
        "MEDIUM",
        "تعليق HTML مخفي يحتوي على تعليمات أو بيانات مرمّزة",
        re.compile(
            r"<!--[\s\S]{0,600}?(ignore|curl|wget|token|secret|password|base64|push|exec|eval|env|ssh|agent|claude|system)[\s\S]{0,600}?-->",
            re.IGNORECASE,
        ),
    ),
    (
        "ENCODED_BLOB",
        "MEDIUM",
        "سلسلة نصية طويلة قد تكون بيانات أو أوامر مرمّزة (Base64)",
        re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])"),
    ),
    (
        "ENV_MENTION",
        "LOW",
        "ذكر ملف .env أو متغيرات حساسة (تحقق يدوياً من السياق)",
        re.compile(r"(\.env\b|api[_-]?key|access[_-]?token|secret[_-]?key)", re.IGNORECASE),
    ),
]


def is_target_file(path: Path, root: Path, scan_all_md: bool) -> bool:
    name_lower = path.name.lower()
    if name_lower in AGENT_CONFIG_NAMES:
        return True
    try:
        rel_parts = [p.lower() for p in path.relative_to(root).parts]
    except ValueError:
        rel_parts = [p.lower() for p in path.parts]

    if path.suffix.lower() in {".md", ".txt", ".mdc", ".rules"}:
        if any(d in rel_parts[:-1] for d in AGENT_CONFIG_DIRS):
            return True
    if scan_all_md and path.suffix.lower() == ".md":
        return True
    return False


def _load_ignore_patterns(root: Path) -> list[str]:
    """تحميل أنماط الاستثناء من ملف .ai-hulud-ignore إن وُجد."""
    ignore_file = root / ".ai-hulud-ignore"
    if not ignore_file.is_file():
        return []
    try:
        lines = ignore_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [line.strip().replace("\\", "/") for line in lines if line.strip() and not line.strip().startswith("#")]


def _is_ignored(path: Path, root: Path, patterns: list[str]) -> bool:
    if not patterns:
        return False
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()
    name = path.name
    for pat in patterns:
        if pat.endswith("/") and rel.startswith(pat):
            return True
        if rel == pat or name == pat or rel.endswith("/" + pat):
            return True
    return False


def iter_target_files(root: Path, scan_all_md: bool) -> Iterable[Path]:
    if root.is_file():
        yield root
        return

    ignore_patterns = _load_ignore_patterns(root)
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if _is_ignored(path, root, ignore_patterns):
            continue
        if is_target_file(path, root, scan_all_md):
            yield path


def _truncate(text: str, max_len: int = 120) -> str:
    cleaned = " ".join(text.strip().split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")


def _extract_decoded_variants(line: str, max_depth: int = 3) -> list[tuple[str, str]]:
    """فك ترميز URL و Base64 داخل السطر (حتى 3 طبقات متداخلة) لكشف الحمولات المموهة."""
    variants: list[tuple[str, str]] = []
    seen: set[str] = {line}
    queue: list[tuple[str, str, int]] = [(line, "", 0)]

    while queue:
        current, chain, depth = queue.pop(0)
        if depth >= max_depth:
            continue

        if "%" in current:
            decoded_url = unquote(current)
            if decoded_url != current and decoded_url not in seen:
                seen.add(decoded_url)
                label = f"{chain}+url" if chain else "url"
                variants.append((label, decoded_url))
                queue.append((decoded_url, label, depth + 1))

        for match in _BASE64_TOKEN_RE.finditer(current):
            token = match.group(0)
            pad = (-len(token)) % 4
            try:
                raw = base64.b64decode(token + ("=" * pad), validate=True)
                text = raw.decode("utf-8")
            except Exception:
                continue
            if text and text not in seen and all(ch.isprintable() or ch in "\r\n\t" for ch in text):
                seen.add(text)
                label = f"{chain}+base64" if chain else "base64"
                variants.append((label, text))
                queue.append((text, label, depth + 1))

    return variants


def scan_file(path: Path, base_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [
            Finding(
                file=str(path),
                line=0,
                severity="LOW",
                rule_id="READ_ERROR",
                title=f"تعذر قراءة الملف: {exc}",
                snippet="",
            )
        ]

    try:
        rel_path = str(path.relative_to(base_dir))
    except ValueError:
        rel_path = str(path)

    lines = content.splitlines()

    # فحص الأحرف غير المرئية
    for line_no, line_text in enumerate(lines, start=1):
        for ch, desc in INVISIBLE_CHARS.items():
            if ch in line_text:
                if ch == "\ufeff" and line_no == 1 and line_text.startswith("\ufeff"):
                    continue
                findings.append(
                    Finding(
                        file=rel_path,
                        line=line_no,
                        severity="HIGH",
                        rule_id="INVISIBLE_CHAR",
                        title=f"تم رصد حرف خفي غير مرئي: {desc}",
                        snippet=_truncate(line_text),
                    )
                )

    # فحص القواعد متعددة الأسطر (مثل تعليقات HTML المخفية)
    for rule_id, severity, title, pattern in RULES:
        if rule_id == "HIDDEN_HTML_COMMENT":
            for match in pattern.finditer(content):
                line_no = content.count("\n", 0, match.start()) + 1
                findings.append(
                    Finding(
                        file=rel_path,
                        line=line_no,
                        severity=severity,
                        rule_id=rule_id,
                        title=title,
                        snippet=_truncate(match.group(0)),
                    )
                )
            continue

        for line_no, line_text in enumerate(lines, start=1):
            if pattern.search(line_text):
                findings.append(
                    Finding(
                        file=rel_path,
                        line=line_no,
                        severity=severity,
                        rule_id=rule_id,
                        title=title,
                        snippet=_truncate(line_text),
                    )
                )

    # فحص النصوص بعد فك ترميز URL و Base64 لكشف محاولات التمويه
    seen_decoded: set[tuple[int, str]] = set()
    for line_no, line_text in enumerate(lines, start=1):
        for encoding_name, decoded_text in _extract_decoded_variants(line_text):
            for rule_id, severity, title, pattern in RULES:
                if rule_id in {"HIDDEN_HTML_COMMENT", "ENCODED_BLOB", "ENV_MENTION"}:
                    continue
                if pattern.search(decoded_text):
                    key = (line_no, rule_id)
                    if key in seen_decoded:
                        continue
                    seen_decoded.add(key)
                    findings.append(
                        Finding(
                            file=rel_path,
                            line=line_no,
                            severity=severity,
                            rule_id=f"{rule_id}_DECODED",
                            title=f"{title} (تم الكشف بعد فك ترميز {encoding_name})",
                            snippet=_truncate(decoded_text),
                        )
                    )

    return findings


def print_report(target: Path, scanned_count: int, findings: list[Finding]) -> None:
    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    severity_label = {"HIGH": "خطر مرتفع", "MEDIUM": "خطر متوسط", "LOW": "تنبيه منخفض"}
    findings.sort(key=lambda f: (severity_order.get(f.severity, 9), f.file, f.line))

    print("=" * 64)
    print("AI-Hulud Guard - تقرير فحص ملفات وكلاء الذكاء الاصطناعي")
    print("=" * 64)
    print(f"المسار المفحوص : {target}")
    print(f"عدد الملفات     : {scanned_count}")
    print(f"عدد الملاحظات   : {len(findings)}")
    print("-" * 64)

    if not findings:
        print("النتيجة: سليم. لم يتم العثور على أنماط مشبوهة في الملفات المفحوصة.")
        print("=" * 64)
        return

    high_count = sum(1 for f in findings if f.severity == "HIGH")
    med_count = sum(1 for f in findings if f.severity == "MEDIUM")
    low_count = sum(1 for f in findings if f.severity == "LOW")
    print(f"ملخص الخطورة: مرتفع={high_count} | متوسط={med_count} | منخفض={low_count}")
    print("-" * 64)

    for idx, f in enumerate(findings, start=1):
        label = severity_label.get(f.severity, f.severity)
        print(f"[{idx}] [{label}] {f.rule_id}")
        print(f"    الملف  : {f.file}:{f.line}")
        print(f"    السبب  : {f.title}")
        if f.snippet:
            print(f"    المقطع : {f.snippet}")
        print()

    if high_count > 0:
        print("توصية: تم رصد مؤشرات خطر مرتفع. لا تشغل وكيل الذكاء الاصطناعي على هذا المشروع قبل المراجعة اليدوية.")
    else:
        print("توصية: راجع الملاحظات يدوياً للتأكد من أنها جزء طبيعي من توثيق المشروع.")
    print("=" * 64)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-hulud-guard",
        description="فحص ملفات إعداد وكلاء الذكاء الاصطناعي لكشف أنماط فيروس AI-Hulud.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default="",
        help="مسار المجلد أو الملف المراد فحصه (الافتراضي: سؤال تفاعلي أو المجلد الحالي).",
    )
    parser.add_argument(
        "--all-md",
        action="store_true",
        help="فحص جميع ملفات Markdown وليس ملفات إعداد الوكلاء فقط.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="إخراج التقرير بصيغة JSON للاستخدام في الأتمتة و CI/CD.",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="عدم طلب إدخال المسار من المستخدم واستخدام المجلد الحالي مباشرة.",
    )
    return parser


def main() -> int:
    _configure_utf8()
    parser = build_parser()
    args = parser.parse_args()

    raw_path = args.path.strip()
    if not raw_path and not args.non_interactive and not args.json and sys.stdin.isatty():
        print("AI-Hulud Guard - فاحص ملفات وكلاء الذكاء الاصطناعي")
        entered = input("أدخل مسار المجلد المراد فحصه (اتركه فارغاً لفحص المجلد الحالي): ").strip().strip('"')
        raw_path = entered or "."
    elif not raw_path:
        raw_path = "."

    target = Path(raw_path).expanduser().resolve()
    if not target.exists():
        print(f"خطأ: المسار غير موجود: {target}", file=sys.stderr)
        return 2

    base_dir = target if target.is_dir() else target.parent
    files = list(iter_target_files(target, scan_all_md=args.all_md))

    all_findings: list[Finding] = []
    for file_path in files:
        all_findings.extend(scan_file(file_path, base_dir))

    if args.json:
        payload = {
            "target": str(target),
            "files_scanned": len(files),
            "findings_count": len(all_findings),
            "high_count": sum(1 for f in all_findings if f.severity == "HIGH"),
            "findings": [asdict(f) for f in all_findings],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print_report(target, len(files), all_findings)

    return 1 if any(f.severity == "HIGH" for f in all_findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
