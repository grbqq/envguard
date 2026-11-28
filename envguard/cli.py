"""envguard komut satırı.

    envguard scan                     # mevcut dizini tara
    envguard scan --path src .env     # belirli yolları tara
    envguard scan --json              # makine okunur çıktı
    envguard scan --fail-on high      # high bulunursa çıkış kodu 1 (CI/pre-commit)
    envguard install-hook             # pre-commit hook kur
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .scanner import scan

SEV_ORDER = {"low": 1, "medium": 2, "high": 3}
COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[94m"}
RESET = "\033[0m"


def _color(text: str, sev: str, enabled: bool) -> str:
    return f"{COLORS.get(sev, '')}{text}{RESET}" if enabled else text


def cmd_scan(args) -> int:
    paths = args.path or ["."]
    res = scan(paths, exclude=tuple(args.exclude or ()))
    if args.min_severity:
        floor = SEV_ORDER.get(args.min_severity, 0)
        res.findings = [f for f in res.findings
                        if SEV_ORDER.get(f.severity, 0) >= floor]
    findings = sorted(res.findings, key=lambda f: (-SEV_ORDER.get(f.severity, 0), f.path))

    if args.json:
        print(json.dumps({"summary": res.summary,
                          "findings": [f.to_dict() for f in findings]},
                         ensure_ascii=False, indent=1))
    else:
        use_color = sys.stdout.isatty() and not args.no_color
        if not findings:
            print(f"temiz: {res.files_scanned} dosya tarandı, sır bulunamadı")
        else:
            for f in findings:
                tag = _color(f"[{f.severity.upper():6}]", f.severity, use_color)
                print(f"{tag} {f.path}:{f.line}  {f.rule_name}")
                print(f"         neden : {f.why}")
                print(f"         değer : {f.masked}  (entropi {f.entropy:.2f})")
                if args.context and f.context:
                    print(f"         satır : {f.context}")
            print()
            print(f"{len(findings)} bulgu · {res.files_scanned} dosya tarandı"
                  f" · {res.files_skipped} dosya atlandı")

    if args.fail_on:
        threshold = SEV_ORDER.get(args.fail_on, 3)
        worst = max((SEV_ORDER.get(f.severity, 0) for f in findings), default=0)
        if worst >= threshold:
            print(f"\nhata: en az bir '{args.fail_on}' bulgu var", file=sys.stderr)
            return 1
    return 0


def cmd_install_hook(args) -> int:
    git_dir = Path(".git")
    if not git_dir.exists():
        print("hata: burada bir git deposu yok (.git bulunamadı)", file=sys.stderr)
        return 1
    hooks = git_dir / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / "pre-commit"
    hook.write_text(
        "#!/bin/sh\n"
        "# envguard tarafından kuruldu\n"
        "python -m envguard.cli scan --path . --fail-on high || {\n"
        '  echo "envguard: sır sızıntısı tespit edildi, commit durduruldu" >&2\n'
        "  exit 1\n"
        "}\n",
        encoding="utf-8",
    )
    hook.chmod(0o755)
    print(f"pre-commit hook kuruldu: {hook}")
    return 0


def cmd_rules(args) -> int:
    from .rules import RULES
    print(f"{len(RULES)} kural:")
    for r in sorted(RULES, key=lambda x: x.id):
        print(f"  [{r.severity:6}] {r.id:<20} {r.name}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="envguard", description="sır sızıntısı tarayıcı")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="dosyaları tara")
    s.add_argument("--path", nargs="*", help="taranacak yollar (varsayılan: .)")
    s.add_argument("--json", action="store_true", help="JSON çıktı")
    s.add_argument("--fail-on", choices=("low", "medium", "high"),
                   help="bu seviyede çıkış kodu 1")
    s.add_argument("--context", action="store_true", help="eşleşen satırı da göster")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("--min-severity", choices=("low", "medium", "high"),
                   help="bu seviyenin altındaki bulguları gösterme")
    s.add_argument("--exclude", nargs="*", default=[],
                   help="glob kalıpları (ör. 'tests/*' '*.lock')")
    s.set_defaults(func=cmd_scan)

    h = sub.add_parser("install-hook", help="git pre-commit hook kur")
    h.set_defaults(func=cmd_install_hook)

    r = sub.add_parser("rules", help="kuralları listele")
    r.set_defaults(func=cmd_rules)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
