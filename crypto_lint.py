#!/usr/bin/env python3
import argparse
import json
import re
import sys
from pathlib import Path
from rich.console import Console
from rich.table import Table

console = Console()
SELF_PATH = Path(__file__).resolve()

IGNORE_DIRS = {
    ".git", ".venv", "venv", "__pycache__", "node_modules", ".idea", ".vscode",
    "lang", "langs", "locale", "locales", "i18n", "translations",
}
IGNORE_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".tar", ".gz",
    ".xz", ".mp4", ".mkv", ".bin", ".exe", ".so", ".pyc", ".woff", ".woff2",
}
DOC_EXTS = {".md", ".markdown", ".rst", ".txt"}

INFRA_EXTS = {
    ".conf", ".cfg", ".cnf", ".ini", ".yml", ".yaml", ".json", ".toml",
    ".env", ".sh", ".bash", ".zsh", ".service", ".pem", ".crt", ".pub",
}
INFRA_NAMES = {
    "Dockerfile", "Caddyfile", "nginx.conf", "sshd_config", "ssh_config",
    "known_hosts", "known_hosts.old", "authorized_keys", "docker-compose.yml",
}

UI_TEXT = {
    "en": {
        "desc": "Static crypto linter for infrastructure configs, Dockerfiles, and code (PQC & P-256 readiness).",
        "err_not_found": "Error: path {target} does not exist!",
        "clean": "✔ Checked {count} files. No legacy or non-PQC crypto primitives found.",
        "table_title": "PQC & Legacy Crypto Audit ({findings} findings in {files} files)",
        "col_loc": "Location",
        "col_issue": "Issue & Recommendation",
        "json_saved": "JSON report saved to {path}",
    },
    "ru": {
        "desc": "Статический крипто-линтер конфигов, Dockerfile и кода на готовность к PQC и дедлайну P-256.",
        "err_not_found": "Ошибка: путь {target} не существует!",
        "clean": "✔ Проверено файлов: {count}. Проблемных крипто-примитивов не найдено.",
        "table_title": "PQC & Legacy Crypto Audit ({findings} находок в {files} файлах)",
        "col_loc": "Файл и строка",
        "col_issue": "Проблема и рекомендация",
        "json_saved": "JSON-отчёт сохранён в {path}",
    },
}

RULES = [
    {
        "id": "PQC-001",
        "severity": "HIGH",
        "pattern": re.compile(
            r"^(?!.*MLKEM768).*\b(prime256v1|secp256r1|P-256|nistp256|elliptic\.P256)\b",
            re.IGNORECASE,
        ),
        "message": {
            "en": "Deprecated ECDSA P-256 curve (March 2027 deprecation deadline)",
            "ru": "Устаревающая кривая ECDSA P-256 (дедлайн отказа — март 2027)",
        },
        "fix": {
            "en": "Migrate to P-384 (secp384r1), Ed25519, or ML-DSA",
            "ru": "Перейти на P-384 (secp384r1) или Ed25519 / ML-DSA",
        },
    },
    {
        "id": "PQC-002",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(\b(rsa[:\-_\s]?(1024|2048)|-newkey\s+rsa:(1024|2048)|openssl\s+genrsa\b.*\b(1024|2048)|"
            r"openssl\s+dhparam\b.*\b(1024|2048)|key_size\s*=\s*(1024|2048)|rsa\.GenerateKey\b.*\b(1024|2048))\b)",
            re.IGNORECASE,
        ),
        "message": {
            "en": "Short RSA key or DH parameters (1024/2048-bit)",
            "ru": "Короткий ключ RSA или параметры DH (1024/2048 бит)",
        },
        "fix": {
            "en": "Use RSA-3072/4096, ECDSA P-384, or Ed25519",
            "ru": "Использовать RSA-3072/4096, ECDSA P-384 или Ed25519",
        },
    },
    {
        "id": "PQC-003",
        "severity": "CRITICAL",
        "pattern": re.compile(r"(?<![!\-])\b(SSLv2|SSLv3|TLSv1(\.0|\.1)?)\b(?!\.[23])", re.IGNORECASE),
        "message": {
            "en": "Legacy SSL/TLS protocol version without modern encryption",
            "ru": "Устаревшая версия протокола SSL/TLS без поддержки современного шифрования",
        },
        "fix": {
            "en": "Restrict to TLSv1.3 (or TLSv1.2 + TLSv1.3 for compatibility)",
            "ru": "Оставить только TLSv1.3 (или TLSv1.2 + TLSv1.3 для совместимости)",
        },
    },
    {
        "id": "PQC-004",
        "severity": "MEDIUM",
        "pattern": re.compile(r"^\s*KexAlgorithms\s+(?!.*(mlkem768|sntrup761)).+$", re.IGNORECASE),
        "message": {
            "en": "SSH KexAlgorithms configured without hybrid post-quantum key exchange",
            "ru": "В конфигурации SSH задан KexAlgorithms без постквантовых гибридов",
        },
        "fix": {
            "en": "Add mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com",
            "ru": "Добавить mlkem768x25519-sha256 или sntrup761x25519-sha512@openssh.com",
        },
    },
    {
        "id": "PQC-005",
        "severity": "MEDIUM",
        "pattern": re.compile(
            r"^\s*(?:FROM|image:)\s+['\"]?(?:[\w.\-]+/)?(alpine:3\.(1[0-9])|ubuntu:(18\.04|20\.04|22\.04)|debian:(buster|bullseye|bookworm))\b",
            re.IGNORECASE,
        ),
        "message": {
            "en": "Base image ships with OpenSSL < 3.5 (no native ML-KEM support)",
            "ru": "Базовый образ поставляется с OpenSSL < 3.5 (нет нативного ML-KEM из коробки)",
        },
        "fix": {
            "en": "Upgrade image to alpine:3.21+ / alpine:edge, ubuntu:24.04+, or debian:trixie",
            "ru": "Обновить образ до alpine:3.21+ / alpine:edge, ubuntu:24.04+ или debian:trixie",
        },
    },
    {
        "id": "PQC-006",
        "severity": "LOW",
        "pattern": re.compile(r"(?<!\!)(?<!exclude=)\b(MD5|SHA1|sha1WithRSAEncryption|RC4|3DES|DES-CBC3)\b", re.IGNORECASE),
        "message": {
            "en": "Weak or deprecated hash/cipher (MD5 / SHA-1 / RC4 / 3DES)",
            "ru": "Устаревший хеш или шифр (MD5 / SHA-1 / RC4 / 3DES)",
        },
        "fix": {
            "en": "Replace with SHA-256/SHA-384 and AEAD ciphers (AES-GCM, ChaCha20-Poly1305)",
            "ru": "Заменить на SHA-256/SHA-384 и AEAD-шифры (AES-GCM, ChaCha20-Poly1305)",
        },
    },
]


def is_target_file(path: Path, include_code: bool, include_docs: bool) -> bool:
    ext = path.suffix.lower()
    name = path.name

    if ext in IGNORE_EXTS:
        return False
    if not include_docs and (ext in DOC_EXTS or name.upper() == "LICENSE"):
        return False

    if not include_code and not include_docs:
        is_infra = (
            ext in INFRA_EXTS
            or name in INFRA_NAMES
            or name.startswith(("Dockerfile", "Caddyfile", "docker-compose"))
        )
        if not is_infra:
            return False

    try:
        chunk = path.read_bytes()[:2048]
        return b"\x00" not in chunk
    except Exception:
        return False


def scan_file(file_path: Path, base_dir: Path, lang: str) -> list[dict]:
    findings = []
    if file_path.resolve() == SELF_PATH:
        return findings

    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return findings

    rel_path = str(file_path.relative_to(base_dir)) if file_path != base_dir else file_path.name

    for line_num, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*")) or "crypto-lint: ignore" in line:
            continue

        # Проверка многострочного YAML/Ansible: type: RSA + size: 1024/2048 на соседних строках
        if re.match(r"^size:\s*(1024|2048)\b", stripped):
            context_window = "\n".join(lines[max(0, line_num - 4):line_num])
            if re.search(r"\btype:\s*['\"]?RSA['\"]?\b", context_window, re.IGNORECASE):
                findings.append({
                    "rule_id": "PQC-002",
                    "severity": "HIGH",
                    "file": rel_path,
                    "line": line_num,
                    "snippet": stripped[:90],
                    "message": RULES[1]["message"][lang],
                    "fix": RULES[1]["fix"][lang],
                })
                continue

        for rule in RULES:
            if rule["pattern"].search(line):
                findings.append({
                    "rule_id": rule["id"],
                    "severity": rule["severity"],
                    "file": rel_path,
                    "line": line_num,
                    "snippet": stripped[:90],
                    "message": rule["message"][lang],
                    "fix": rule["fix"][lang],
                })
    return findings


def collect_files(target: Path, include_code: bool, include_docs: bool) -> list[Path]:
    if target.is_file():
        return [target]
    files = []
    for item in target.rglob("*"):
        if any(part.lower() in IGNORE_DIRS for part in item.parts):
            continue
        if item.is_file() and item.resolve() != SELF_PATH:
            if is_target_file(item, include_code, include_docs):
                files.append(item)
    return sorted(files)


def main():
    parser = argparse.ArgumentParser(
        description="Static crypto linter for infrastructure configs, Dockerfiles, and code (PQC & P-256 readiness)."
    )
    parser.add_argument("target", nargs="?", default=".", help="Target directory or file path (default: current dir)")
    parser.add_argument("-l", "--lang", choices=["en", "ru"], default="en", help="Output language: en or ru (default: en)")
    parser.add_argument("-o", "--output", help="Save JSON report to file")
    parser.add_argument("--ci", action="store_true", help="Exit with code 1 if issues are found (for CI/CD)")
    parser.add_argument("--code", action="store_true", help="Also scan source code (.py, .go, .js, etc.)")
    parser.add_argument("--include-docs", action="store_true", help="Also scan documentation files (.md, .txt, .rst)")

    args = parser.parse_args()
    ui = UI_TEXT[args.lang]
    target = Path(args.target).resolve()

    if not target.exists():
        console.print(f"[bold red]{ui['err_not_found'].format(target=target)}[/bold red]")
        sys.exit(2)

    files = collect_files(target, args.code, args.include_docs)
    all_findings = []
    for f in files:
        all_findings.extend(scan_file(f, target, args.lang))

    if not all_findings:
        console.print(f"[bold green]{ui['clean'].format(count=len(files))}[/bold green]")
        if args.output:
            Path(args.output).write_text("[]", encoding="utf-8")
        sys.exit(0)

    table = Table(title=ui["table_title"].format(findings=len(all_findings), files=len(files)))
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column(ui["col_loc"], style="bold")
    table.add_column(ui["col_issue"])

    sev_colors = {
        "CRITICAL": "[bold red]CRITICAL[/bold red]",
        "HIGH": "[red]HIGH[/red]",
        "MEDIUM": "[yellow]MEDIUM[/yellow]",
        "LOW": "[dim]LOW[/dim]",
    }

    for item in all_findings:
        loc = f"{item['file']}:{item['line']}\n[dim]{item['snippet']}[/dim]"
        desc = f"{item['message']}\n[green]→ {item['fix']}[/green]"
        table.add_row(
            item["rule_id"],
            sev_colors.get(item["severity"], item["severity"]),
            loc,
            desc,
        )

    console.print(table)

    if args.output:
        out = Path(args.output)
        out.write_text(json.dumps(all_findings, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"[dim]{ui['json_saved'].format(path=out.resolve())}[/dim]")

    if args.ci:
        sys.exit(1)


if __name__ == "__main__":
    main()
