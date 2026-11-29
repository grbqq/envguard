"""envguard testleri."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from envguard.rules import RULES, is_placeholder, mask, shannon_entropy
from envguard.scanner import iter_files, scan, scan_line

# --- test fixture üretimi ---------------------------------------------------
# Değerler parça parça birleştirilir: dosyada tam bir anahtar görünmez
# (GitHub kendi secret scanning'i ile böyle dosyaları bloklar), ama kural
# çalışma anında gerçek deseni görür.
def _fixture(*parts: str) -> str:
    return "".join(parts)


AWS = _fixture("AKIA", "IOSFODNN7EXAMPL", "E")          # 20 karakter
GH  = _fixture("ghp_", "aBcDeFgHiJkLmNoPqRsTuVwXyZ", "0123456789")
SLK = _fixture("xoxb-", "123456789012-", "abcdefghijkl")
STRIPE = _fixture("sk_", "live_", "abcdefghijklmnopqrstuvwx")
OAI = _fixture("sk-", "abcdefghijklmnopqrst", "T3BlbkFJ", "abcdefghijklmnopqrst")
GL = _fixture("glpat-", "abcdefghij1234567890")
GOOG = _fixture("AIza", "SyA1234567890abcdefghijklmnopqrstuv")


def _rules(rule_id):
    return [r for r in RULES if r.id == rule_id]


# ---- yardımcılar -----------------------------------------------------------
def test_mask_hides_middle():
    m = mask(AWS, keep=2)
    assert m.startswith("AK") and m.endswith("LE")
    assert "IOSFODNN7EXAM" not in m


def test_mask_short_value_fully_hidden():
    assert mask("abc") == "***"


def test_entropy_high_for_random():
    assert shannon_entropy("aB3$xY9!qW2#eR5") > 3.0


def test_entropy_zero_for_empty():
    assert shannon_entropy("") == 0.0


@pytest.mark.parametrize("val", ["", "xxxx", "changeme", "${TOKEN}", "<your_key>",
                                 "placeholder", "password", "abc123"])
def test_placeholders_detected(val):
    assert is_placeholder(val)


def test_real_value_not_placeholder():
    assert not is_placeholder(AWS)


# ---- kural testleri: pozitif ----------------------------------------------
@pytest.mark.parametrize("rule_id,line", [
    ("aws_access_key", "AWS_ACCESS_KEY_ID=" + AWS),
    ("github_token", "token: " + GH),
    ("slack_token", "SLACK=" + SLK),
    ("stripe_key", "stripe = " + STRIPE),
    ("openai_key", "OPENAI=" + OAI),
    ("private_key", "-----BEGIN RSA PRIVATE KEY-----"),
    ("db_url", "DATABASE_URL=postgres://user:sifre123@db.example.com:5432/app"),
    ("gitlab_token", "GITLAB_TOKEN=" + GL),
    ("google_api", "key=" + GOOG),
])
def test_rules_positive(rule_id, line):
    out = scan_line("test.env", 1, line, _rules(rule_id))
    assert out, f"{rule_id} yakalamadı: {line}"
    assert out[0].rule_id == rule_id
    assert "*" in out[0].masked


# ---- kural testleri: negatif (yanlış pozitif olmamalı) --------------------
@pytest.mark.parametrize("rule_id,line", [
    ("aws_access_key", "AWS_ACCESS_KEY_ID=AKIAXXXXXXXXXXXXXX"),
    ("github_token", "github_token=changeme"),
    ("generic_secret", "password_min_length=12"),
    ("generic_secret", "password_field=hint"),
    ("stripe_key", "stripe_key=sk_test_placeholder"),
    ("db_url", "DATABASE_URL=postgres://user@db:5432/app"),
])
def test_rules_negative(rule_id, line):
    out = scan_line("test.env", 1, line, _rules(rule_id))
    assert not out, f"{rule_id} yanlış pozitif: {line}"


def test_generic_secret_needs_entropy():
    # düşük entropili değer generic kuralı tetiklememeli
    assert not scan_line("a.env", 1, "api_key: aaaaaaaaaaaaaaaa", _rules("generic_secret"))
    # yüksek entropili değer tetiklemeli
    assert scan_line("a.env", 1, "api_key: Xk9$mQ2!vL8pR5zW",
                     _rules("generic_secret"))


# ---- dosya / dizin tarama -------------------------------------------------
def test_scan_file(tmp_path):
    f = tmp_path / ".env"
    f.write_text("SAFE=1\nAWS_ACCESS_KEY_ID=" + AWS + "\n", encoding="utf-8")
    res = scan([str(tmp_path)])
    assert len(res.findings) == 1
    assert res.findings[0].line == 2
    assert res.findings[0].severity == "high"


def test_scan_skips_git_dir(tmp_path):
    g = tmp_path / ".git"
    g.mkdir()
    (g / "config").write_text("token = " + GH)
    res = scan([str(tmp_path)])
    assert res.findings == []


def test_scan_skips_binary(tmp_path):
    (tmp_path / "x.png").write_bytes(AWS.encode())
    res = scan([str(tmp_path)])
    assert res.findings == []


def test_scan_missing_path_records_error(tmp_path):
    res = scan([str(tmp_path / "yok")])
    assert res.errors


def test_summary():
    res = scan_line("a.env", 1, "AWS_ACCESS_KEY_ID=" + AWS)
    from envguard.scanner import ScanResult
    s = ScanResult(findings=res, files_scanned=1)
    sum_ = s.summary
    assert sum_["findings"] == 1
    assert sum_["by_severity"]["high"] == 1


# ---- CLI -------------------------------------------------------------------
def test_cli_json(tmp_path, capsys):
    (tmp_path / ".env").write_text("AWS_ACCESS_KEY_ID=" + AWS + "\n")
    from envguard.cli import main
    code = main(["scan", "--path", str(tmp_path), "--json", "--no-color"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["findings"] == 1


def test_cli_fail_on(tmp_path):
    (tmp_path / ".env").write_text("AWS_ACCESS_KEY_ID=" + AWS + "\n")
    from envguard.cli import main
    assert main(["scan", "--path", str(tmp_path), "--fail-on", "high", "--no-color"]) == 1


def test_cli_clean(tmp_path, capsys):
    (tmp_path / ".env").write_text("SAFE=1\n")
    from envguard.cli import main
    assert main(["scan", "--path", str(tmp_path), "--no-color"]) == 0
    assert "temiz" in capsys.readouterr().out


def test_cli_rules(capsys):
    from envguard.cli import main
    assert main(["rules"]) == 0
    assert "aws_access_key" in capsys.readouterr().out


# ---- .envguardignore -------------------------------------------------------
def test_ignore_parse_formats():
    from envguard.ignore import parse
    spec = parse("""
# yorum
tests/fixtures/*.env
config/settings.py:12
rule:generic_secret
pattern:AKIA****************
""")
    kinds = [(e.kind, e.value) for e in spec.entries]
    assert ("file", "tests/fixtures/*.env") in kinds
    assert ("line", "12") in kinds
    assert ("rule", "generic_secret") in kinds
    assert ("pattern", "AKIA****************") in kinds


def test_ignore_line_entry_has_file_glob():
    from envguard.ignore import parse
    spec = parse("config/settings.py:12")
    e = spec.entries[0]
    assert e.kind == "line" and e.value == "12" and e.file_glob == "config/settings.py"


def test_ignore_empty_and_missing(tmp_path):
    from envguard.ignore import load, parse
    assert not parse("")
    assert not load(str(tmp_path / "yok.envguardignore"))


def test_ignore_suppresses_file_glob(tmp_path):
    from envguard.ignore import parse
    f = tmp_path / "fixture.env"
    f.write_text("AWS_ACCESS_KEY_ID=" + AWS + "\n")
    from envguard.scanner import scan
    clean = scan([str(tmp_path)])
    assert clean.findings
    muted = scan([str(tmp_path)], ignore=parse(str(f) + "*"))
    assert not muted.findings
    assert muted.suppressed


def test_ignore_suppresses_rule_id(tmp_path):
    from envguard.ignore import parse
    f = tmp_path / "a.env"
    f.write_text("AWS_ACCESS_KEY_ID=" + AWS + "\n")
    from envguard.scanner import scan
    muted = scan([str(tmp_path)], ignore=parse("rule:aws_access_key"))
    assert not muted.findings and muted.suppressed
    assert all(x.rule_id == "aws_access_key" for x in muted.suppressed)


def test_ignore_line_specific(tmp_path):
    from envguard.ignore import parse
    f = tmp_path / "multi.env"
    f.write_text("AWS_ACCESS_KEY_ID=" + AWS + "\nAWS_ACCESS_KEY_ID=" + AWS + "\n")
    from envguard.scanner import scan
    spec = parse(f"{f}:1")
    res = scan([str(tmp_path)], ignore=spec)
    assert len(res.suppressed) == 1
    assert len(res.findings) == 1
    assert res.suppressed[0].line == 1


def test_ignore_pattern_matches_masked_value(tmp_path):
    from envguard.ignore import parse
    f = tmp_path / "p.env"
    f.write_text("AWS_ACCESS_KEY_ID=" + AWS + "\n")
    from envguard.scanner import scan
    masked = scan([str(tmp_path)]).findings[0].masked
    res = scan([str(tmp_path)], ignore=parse("pattern:" + masked))
    assert not res.findings and res.suppressed


def test_scan_summary_reports_suppressed(tmp_path):
    from envguard.ignore import parse
    f = tmp_path / "a.env"
    f.write_text("AWS_ACCESS_KEY_ID=" + AWS + "\n")
    from envguard.scanner import scan
    res = scan([str(tmp_path)], ignore=parse("rule:aws_access_key"))
    assert res.summary["suppressed"] == 1
    assert res.summary["findings"] == 0


def test_cli_ignore_file(tmp_path, capsys):
    from envguard.cli import main
    f = tmp_path / "a.env"
    f.write_text("AWS_ACCESS_KEY_ID=" + AWS + "\n")
    ig = tmp_path / ".envguardignore"
    ig.write_text("rule:aws_access_key\n")
    code = main(["scan", "--path", str(tmp_path), "--ignore-file", str(ig),
                 "--no-color"])
    out = capsys.readouterr().out
    assert code == 0
    assert "susturuldu" in out


def test_cli_no_ignore(tmp_path, capsys):
    from envguard.cli import main
    f = tmp_path / "a.env"
    f.write_text("AWS_ACCESS_KEY_ID=" + AWS + "\n")
    ig = tmp_path / ".envguardignore"
    ig.write_text("rule:aws_access_key\n")
    code = main(["scan", "--path", str(tmp_path), "--ignore-file", str(ig),
                 "--no-ignore", "--no-color", "--fail-on", "high"])
    assert code == 1        # susturma kapalı -> bulgu var


# ---- yalnızca sahnelenmiş dosyalar (--staged) -----------------------------
def _git(cwd, *args):
    import subprocess
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True,
                          text=True, check=True)


def _have_git() -> bool:
    import shutil
    return shutil.which("git") is not None


def test_staged_files_lists_only_index(tmp_path):
    if not _have_git():
        pytest.skip("git yok")
    from envguard.cli import _staged_files
    import os
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "t@t.t")
    _git(tmp_path, "config", "user.name", "t")
    (tmp_path / "committed.env").write_text("a=1\n")
    _git(tmp_path, "add", "committed.env")
    _git(tmp_path, "commit", "-m", "init")
    (tmp_path / "staged.env").write_text("b=2\n")
    _git(tmp_path, "add", "staged.env")
    cwd = os.getcwd()
    try:
        os.chdir(tmp_path)
        files = _staged_files()
    finally:
        os.chdir(cwd)
    assert files == ["staged.env"]


def test_scan_staged_only_reports_index(tmp_path, capsys):
    if not _have_git():
        pytest.skip("git yok")
    import os
    from envguard.cli import main
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "t@t.t")
    _git(tmp_path, "config", "user.name", "t")
    # commit'lenmiş dosyada sır var ama sahnelenmemiş -> raporlanmamalı
    (tmp_path / "old.env").write_text("AWS_ACCESS_KEY_ID=" + AWS + "\n")
    _git(tmp_path, "add", "old.env")
    _git(tmp_path, "commit", "-m", "init")
    # sahnelenen dosya temiz
    (tmp_path / "new.env").write_text("region=eu\n")
    _git(tmp_path, "add", "new.env")
    cwd = os.getcwd()
    try:
        os.chdir(tmp_path)
        code = main(["scan", "--staged", "--no-color", "--no-ignore",
                     "--fail-on", "high"])
        out = capsys.readouterr().out
    finally:
        os.chdir(cwd)
    assert code == 0
    assert "sır bulunamadı" in out or "0 bulgu" in out


def test_install_hook_uses_staged(tmp_path):
    if not _have_git():
        pytest.skip("git yok")
    import os
    from envguard.cli import main
    _git(tmp_path, "init")
    cwd = os.getcwd()
    try:
        os.chdir(tmp_path)
        assert main(["install-hook"]) == 0
        hook = (tmp_path / ".git" / "hooks" / "pre-commit").read_text()
    finally:
        os.chdir(cwd)
    assert "--staged" in hook
    assert "--path ." not in hook
