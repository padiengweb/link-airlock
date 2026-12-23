"""Command line. See `python -m airlock --help`."""
import argparse
import html
import os
import secrets
from pathlib import Path

from . import mail
from .gate import make_server
from .sandbox import run
from .verdict import judge


def main():
    parser = argparse.ArgumentParser(prog="airlock", description="Open email links in a disposable sandbox first.")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="open one link in the sandbox and print the verdict")
    check.add_argument("url")
    check.add_argument("--lab", action="store_true", help="use the practice sites")
    check.add_argument("--bait", action="store_true",
                       help="also type a made-up password into login forms (always on in the lab)")
    lab_cmd = sub.add_parser("lab", help="practice inbox whose links go through the gate")
    lab_cmd.add_argument("--port", type=int, default=8080)
    serve = sub.add_parser("serve", help="run the gate for real links (needs AIRLOCK_KEY)")
    serve.add_argument("--port", type=int, default=8080)
    for command in (check, lab_cmd, serve):
        command.add_argument("--isolation", choices=["auto", "vm", "box"], default="auto",
                             help="vm: a separate virtual computer. box: a lighter sandbox. "
                                  "auto: vm if it is set up and this machine has KVM, otherwise box")
    protect = sub.add_parser("rewrite", help="route an email's links through the gate (needs AIRLOCK_KEY)")
    protect.add_argument("source")
    protect.add_argument("target")
    protect.add_argument("--gate", default="http://127.0.0.1:8080")
    args = parser.parse_args()

    if args.command == "check":
        lab = None
        if args.lab:
            from lab import site
            _, lab = site.start()
        report = run(args.url, lab=lab, bait=args.bait or args.lab, isolation=args.isolation)
        verdict = judge(report)
        print(f"{verdict.action.upper()}  (score {verdict.score}/100, isolation: {report.get('isolation')})")
        for points, sentence in verdict.reasons:
            print(f"  +{points:<3} {sentence}")
        return

    if args.command == "lab":
        from lab import site
        _, lab = site.start()
        key, gate = secrets.token_bytes(32), f"http://127.0.0.1:{args.port}"
        inbox = "<h1>Practice inbox</h1><ul>" + "".join(
            f'<li><a href="{html.escape(mail.wrap(url, gate, key))}">{html.escape(name)}</a><br>{html.escape(about)}</li>'
            for name, url, _, about in site.CASES) + "</ul>"
        server = make_server(args.port, key, lab=lab, bait=True, inbox=inbox, isolation=args.isolation)
        print(f"Practice inbox: {gate}/  (Ctrl+C to stop)")
    else:
        key = os.environ.get("AIRLOCK_KEY", "").encode()
        if len(key) < 32:
            parser.error("set AIRLOCK_KEY to a secret of at least 32 characters")
        if args.command == "rewrite":
            new, links = mail.rewrite(Path(args.source).read_bytes(), args.gate, key)
            Path(args.target).write_bytes(new)
            print(f"{len(links)} link(s) now go through the gate")
            return
        server = make_server(args.port, key, isolation=args.isolation)
        print(f"Gate running on port {args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
