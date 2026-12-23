"""Open every lab link for real and save what happened.

    python scripts/run_lab.py box|vm           writes docs/runs-box.json or docs/runs-vm.json
    python scripts/run_lab.py vm "Event page"  replaces one run in that file
"""
import hashlib
import json
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from airlock import vm  # noqa: E402
from airlock.detonate import DECOYS  # noqa: E402
from airlock.sandbox import run  # noqa: E402
from airlock.verdict import judge  # noqa: E402
from lab import site  # noqa: E402


def fingerprint(folder):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.iterdir())}


def main(isolation, only=None):
    # The same documents on this computer, to check that nothing in here changes.
    here = tempfile.TemporaryDirectory(prefix="my-documents-")
    documents = Path(here.name)
    for name in DECOYS:
        (documents / name).write_text(f"DECOY file {name}. It holds nothing real.\n")
    original = fingerprint(documents)
    server, lab = site.start()

    def one(case):
        name, url, phishing, about = case
        began = time.time()
        report = run(url, lab=lab, bait=True, isolation=isolation, detonate=True)
        verdict = judge(report)
        return {"name": name, "url": url, "phishing": phishing, "about": about,
                "seconds": round(time.time() - began, 1),
                "emulated": isolation == "vm" and not vm.has_kvm(), "action": verdict.action,
                "host_files_unchanged": fingerprint(documents) == original,
                "score": verdict.score, "reasons": verdict.reasons, **report}

    with ThreadPoolExecutor(2 if isolation == "vm" else 3) as pool:
        runs = list(pool.map(one, [c for c in site.CASES if only in (None, c[0])]))
    server.shutdown()
    here.cleanup()
    target = ROOT / "docs" / f"runs-{isolation}.json"
    if only:
        runs = [runs[0] if r["name"] == only else r for r in json.loads(target.read_text())]
    target.write_text(json.dumps(runs, indent=1) + "\n")
    for r in runs:
        print(f"{'PHISH' if r['phishing'] else 'legit'} {r['action']:5} {r['score']:3} {r['seconds']:4}s {r['name']}")
        for points, sentence in r["reasons"]:
            print(f"        +{points} {sentence}")


if __name__ == "__main__":
    main(*sys.argv[1:3])
