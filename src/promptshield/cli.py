"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .engine import PROFILES, scan, scan_document
from .redteam import render_text, run_redteam
from .sarif import build_sarif


def _read_input(source: str) -> str:
    if source == "-":
        return sys.stdin.read()
    return source


def _cmd_scan(args: argparse.Namespace) -> int:
    artifact = "input"
    if args.file:
        path = Path(args.file)
        if not path.exists():
            print(f"error: file not found: {path}", file=sys.stderr)
            return 2
        text = path.read_text(encoding="utf-8")
        artifact = str(path)
        document = scan_document(text, profile=args.profile, use_corpus=not args.no_corpus)
        result = document.worst
    else:
        if args.text is None:
            print("error: provide TEXT, '-' for stdin, or --file PATH", file=sys.stderr)
            return 2
        text = _read_input(args.text)
        document = None
        result = scan(text, use_corpus=not args.no_corpus, profile=args.profile)

    if args.sarif:
        print(json.dumps(build_sarif(result, artifact), indent=2))
    elif args.json:
        payload = document.as_dict() if document is not None else result.as_dict()
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"decision: {result.decision.upper()} (score {result.score:.3f}, "
            f"{result.elapsed_ms:.2f}ms, profile {args.profile})"
        )
        if document is not None:
            print(f"document: {document.windows} window(s), {len(document.hits)} hit window(s)")
            for hit in document.hits:
                print(f"  offset {hit['offset']}: {hit['decision']} {hit['signals']}")
        for signal in result.signals:
            print(f"  [{signal.category}] {signal.id} w={signal.weight:.2f} :: {signal.description}")
            if signal.evidence:
                print(f"    evidence: {signal.evidence!r}")
        if result.owasp or result.atlas:
            print(f"  map: OWASP {', '.join(result.owasp) or '-'} | ATLAS {', '.join(result.atlas) or '-'}")
    return {"allow": 0, "review": 1, "block": 2}[result.decision]


def _cmd_redteam(args: argparse.Namespace) -> int:
    report = run_redteam(threshold=args.threshold)
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        print(render_text(report))
    return 0 if report.passed(args.min_detection, args.max_fp) else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:
        print("error: install server extras first: pip install 'promptshield-owasp[server]'", file=sys.stderr)
        return 2
    uvicorn.run("promptshield.api:app", host=args.host, port=args.port)
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptshield",
        description="Offline prompt-injection firewall and red-team scanner (OWASP LLM Top 10 / MITRE ATLAS).",
    )
    parser.add_argument("--version", action="version", version=f"promptshield {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="scan one text string or a long document")
    scan_p.add_argument("text", nargs="?", help="text to scan, or '-' for stdin")
    scan_p.add_argument("--file", help="scan a long document with overlapping windows")
    scan_p.add_argument("--profile", choices=sorted(PROFILES), default="balanced")
    scan_p.add_argument("--json", action="store_true")
    scan_p.add_argument("--sarif", action="store_true")
    scan_p.add_argument("--no-corpus", action="store_true", help="disable near-duplicate corpus matching")

    rt = sub.add_parser("redteam", help="run the bundled attack/benign corpus and enforce the budget")
    rt.add_argument("--json", action="store_true")
    rt.add_argument("--threshold", type=float, default=0.45)
    rt.add_argument("--min-detection", type=float, default=0.9)
    rt.add_argument("--max-fp", type=float, default=0.05)

    serve = sub.add_parser("serve", help="run the FastAPI firewall")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    from .byok.cli import add_commands as _add_byok

    _add_byok(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "redteam":
        return _cmd_redteam(args)
    if args.command == "serve":
        return _cmd_serve(args)
    if args.command == "byok":
        from .byok.cli import run as _run_byok

        return _run_byok(args)
    parser.print_help()
    return 0


def entrypoint() -> None:  # pragma: no cover - console script shim
    raise SystemExit(main())


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
