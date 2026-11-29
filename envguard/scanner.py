"""Tarama motoru: dosyaları gezer, kuralları uygular, bulguları döndürür."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Sequence

from .ignore import IgnoreSpec, apply as apply_ignore
from .rules import NOISE_KEYS, RULES, Rule, is_placeholder, mask, shannon_entropy

#: Taranmayacak dizinler
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__",
             ".pytest_cache", "dist", "build", ".mypy_cache", ".tox",
             "site-packages", ".idea", ".vscode"}

#: Taranacak dosya uzantıları / adları
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
              ".zip", ".gz", ".tar", ".bz2", ".7z", ".rar", ".exe", ".dll",
              ".so", ".dylib", ".bin", ".woff", ".woff2", ".ttf", ".otf",
              ".mp3", ".mp4", ".mov", ".avi", ".db", ".sqlite", ".pyc"}

MAX_FILE_BYTES = 2 * 1024 * 1024   # 2 MB üstü atlanır
MAX_LINE_LEN = 4000


@dataclass
class Finding:
    """Tek bir sır bulgusu."""

    path: str
    line: int
    rule_id: str
    rule_name: str
    severity: str
    why: str
    masked: str
    entropy: float
    context: str = ""

    def to_dict(self) -> dict:
        return {
            "path": self.path, "line": self.line, "rule": self.rule_id,
            "name": self.rule_name, "severity": self.severity, "why": self.why,
            "masked": self.masked, "entropy": round(self.entropy, 2),
        }


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    suppressed: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    errors: List[str] = field(default_factory=list)

    @property
    def summary(self) -> dict:
        by_sev: dict = {}
        for f in self.findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        return {
            "findings": len(self.findings),
            "suppressed": len(self.suppressed),
            "by_severity": by_sev,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "errors": len(self.errors),
        }


def iter_files(root: Path) -> Iterator[Path]:
    """Dizini gezer, atlanacak dosya/dizinleri eler."""
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            if p.suffix.lower() in BINARY_EXT:
                continue
            yield p


def _is_noise(line: str) -> bool:
    """Satır gürültü mü (ör. password_field=... gibi)?"""
    m = NOISE_KEYS.search(line)
    return bool(m)


def scan_line(path: str, lineno: int, line: str,
              rules: Sequence[Rule] = tuple(RULES)) -> List[Finding]:
    """Tek satırı kurallarla tarar."""
    out: List[Finding] = []
    if len(line) > MAX_LINE_LEN:
        line = line[:MAX_LINE_LEN]
    if _is_noise(line):
        return out
    for rule in rules:
        for m in rule.pattern.finditer(line):
            value = m.group(1) if m.groups() else m.group(0)
            if is_placeholder(value):
                continue
            if len(value) < rule.min_len:
                continue
            ent = shannon_entropy(value)
            # genel sır kuralı için entropi eşiği: düşükse gürültüdür
            if rule.id == "generic_secret" and ent < 3.0:
                continue
            out.append(Finding(
                path=path, line=lineno, rule_id=rule.id, rule_name=rule.name,
                severity=rule.severity, why=rule.why,
                masked=mask(value), entropy=ent,
                context=line.strip()[:160],
            ))
            break  # aynı satırda aynı kuraldan tek bulgu
    return out


def scan_file(path: Path, rules: Sequence[Rule] = tuple(RULES)) -> List[Finding]:
    """Tek dosyayı tarar."""
    out: List[Finding] = []
    try:
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            return out
        text = path.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeError):
        return out
    for i, line in enumerate(text.splitlines(), start=1):
        out.extend(scan_line(str(path), i, line, rules))
    return out


def _excluded(path: Path, patterns: Sequence[str]) -> bool:
    """Yol, dışlama kalıplarından birine uyuyor mu?"""
    import fnmatch
    text = str(path)
    for pat in patterns:
        if fnmatch.fnmatch(text, pat) or fnmatch.fnmatch(path.name, pat):
            return True
    return False


def scan(paths: Iterable[str], rules: Sequence[Rule] = tuple(RULES),
         exclude: Sequence[str] = (),
         ignore: Optional[IgnoreSpec] = None) -> ScanResult:
    """Verilen yolları tarar.

    ignore verilirse eşleşen bulgular `findings` yerine `suppressed` listesine
    gider; böylece `--fail-on` eşiğini tetiklemez ama raporda görünür.
    """
    res = ScanResult()
    seen: set = set()
    for p in paths:
        root = Path(p)
        if not root.exists():
            res.errors.append(f"yol yok: {p}")
            continue
        for f in iter_files(root):
            real = str(f.resolve())
            if real in seen:
                continue
            seen.add(real)
            if exclude and _excluded(f, exclude):
                res.files_skipped += 1
                continue
            try:
                res.files_scanned += 1
                res.findings.extend(scan_file(f, rules))
            except Exception as exc:
                res.errors.append(f"{f}: {exc}")
    if ignore:
        res.findings, res.suppressed = apply_ignore(ignore, res.findings)
    return res
