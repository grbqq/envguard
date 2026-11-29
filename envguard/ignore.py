"""`.envguardignore` — bilinen yanlış pozitifleri susturma dosyası.

Biçim (satır başına bir kural, `#` yorum):

    # test fixture'ları bilerek sahte anahtar içerir
    tests/fixtures/*.env          # bu dosyalardaki TÜM bulgular
    config/settings.py:12         # yalnızca o satır
    rule:generic_secret           # bu kuralın tüm bulguları
    pattern:AKIA****************  # maskelenmiş değer glob'u

Tasarım notu: susturulan bulgular SİLİNMEZ, ayrı sayılır ve raporlanır
("N bulgu .envguardignore ile susturuldu"). Böylece bir sızıntı sessizce
gizlenmiş olmaz.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence

DEFAULT_NAME = ".envguardignore"


@dataclass
class IgnoreEntry:
    """Tek bir susturma kuralı."""

    kind: str                 # file | line | rule | pattern
    value: str
    raw: str = ""
    file_glob: str = ""       # line türü için dosya kalıbı

    def matches(self, finding) -> bool:
        path = str(getattr(finding, "path", ""))
        name = Path(path).name
        if self.kind == "file":
            return (fnmatch.fnmatch(path, self.value)
                    or fnmatch.fnmatch(name, self.value))
        if self.kind == "line":
            if int(getattr(finding, "line", -1)) != int(self.value):
                return False
            if not self.file_glob:
                return True
            return (fnmatch.fnmatch(path, self.file_glob)
                    or fnmatch.fnmatch(name, self.file_glob))
        if self.kind == "rule":
            rid = str(getattr(finding, "rule_id", ""))
            rname = str(getattr(finding, "rule_name", ""))
            return self.value in (rid, rname) or \
                fnmatch.fnmatch(rid, self.value) or \
                fnmatch.fnmatch(rname, self.value)
        if self.kind == "pattern":
            return fnmatch.fnmatch(str(getattr(finding, "masked", "")), self.value)
        return False


@dataclass
class IgnoreSpec:
    entries: List[IgnoreEntry] = field(default_factory=list)
    source: Optional[str] = None

    def __bool__(self) -> bool:
        return bool(self.entries)

    def match(self, finding) -> Optional[IgnoreEntry]:
        """Bulgu susturuluyor mu? Eşleşen kuralı döndürür."""
        for e in self.entries:
            if e.matches(finding):
                return e
        return None


def parse(text: str, source: Optional[str] = None) -> IgnoreSpec:
    spec = IgnoreSpec(source=source)
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("rule:"):
            value = line[len("rule:"):].strip()
            if value:
                spec.entries.append(IgnoreEntry("rule", value, raw))
            continue
        if line.startswith("pattern:"):
            value = line[len("pattern:"):].strip()
            if value:
                spec.entries.append(IgnoreEntry("pattern", value, raw))
            continue
        # dosya:satır  (yalnızca son parça sayıysa satır kuralı)
        if ":" in line:
            head, _, tail = line.rpartition(":")
            if head and tail.isdigit():
                spec.entries.append(IgnoreEntry(
                    "line", tail, raw, file_glob=head))
                continue
        spec.entries.append(IgnoreEntry("file", line, raw))
    return spec


def load(path: Optional[str] = None) -> IgnoreSpec:
    """Ignore dosyasını yükler; yoksa boş spec döndürür."""
    p = Path(path) if path else Path(DEFAULT_NAME)
    if not p.is_file():
        return IgnoreSpec(source=None)
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return IgnoreSpec(source=None)
    return parse(text, source=str(p))


def apply(spec: IgnoreSpec, findings: Sequence) -> tuple:
    """(gösterilecek, susturulan) olarak ayırır."""
    if not spec:
        return list(findings), []
    kept, muted = [], []
    for f in findings:
        if spec.match(f):
            muted.append(f)
        else:
            kept.append(f)
    return kept, muted
