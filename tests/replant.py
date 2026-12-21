"""Re-measures the planted bugs of tests/mutations.py in a disposable copy (final review finding 3),
one JSON line per bug: the revision, what `tools/b build //fips180 //sha2` said, and (for bugs in
the code) what the tests said on a driver built there without proofs. From the repository's root:

    git worktree add --detach ../rattle-sha2-plant
    cp user.bazelrc ../rattle-sha2-plant/ 2>/dev/null
    python3 -I tests/replant.py ../rattle-sha2-plant results.jsonl M6 M7 … K79 …   # whole logs in results.jsonl.logs/

Run from this checkout: tests/mutations.py refuses to write anywhere but the disposable copy.
With RATTLE_CPUS set, each Bazel command goes through tools/b's CPU lock on its own. (This
script was tests/replant256.py until 21 Dec 2026.)
"""
import json
import pathlib
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
TWIN_ONLY = {"M10"}
TESTS = [["cavp.py"], ["acvp.py"], ["wycheproof.py"], ["rfc4231.py"], ["differential.py", "4000", "1"],
         ["differential.py", "4000", "2"], ["protocol.py"]]


def run(cmd, cwd, timeout=21600):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def main():
    target = pathlib.Path(sys.argv[1]).resolve()
    out = pathlib.Path(sys.argv[2])
    logs = pathlib.Path(str(out) + ".logs")   # each proof build's whole output, beside OUT
    logs.mkdir(exist_ok=True)
    if target == ROOT:
        raise SystemExit("the disposable copy must not be this checkout")
    rev = subprocess.run(["git", "-C", str(target), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    for bug in sys.argv[3:]:
        run(["git", "checkout", "--", "."], target)
        rc, text = run([sys.executable, "-I", str(ROOT / "tests" / "mutations.py"), bug, str(target)], ROOT)
        if rc != 0:
            out.open("a").write(json.dumps({"bug": bug, "rev": rev, "applied": False, "why": text[-300:]}) + "\n")
            continue
        start = time.time()
        rc, text = run(["tools/b", "build", "//fips180", "//sha2"], target)
        (logs / ("%s.log" % bug)).write_text(text)
        keep = [l.strip()[:300] for l in text.splitlines()
                if l.startswith("error") or l.lstrip().startswith("--> ") or l.lstrip().startswith("goal ")][:6]
        rec = {"bug": bug, "rev": rev, "applied": True, "proof_build_rc": rc, "proof_refusal": keep,
               "proof_build_seconds": round(time.time() - start)}
        if bug not in TWIN_ONLY:
            run([sys.executable, "-I", str(ROOT / "tests" / "mutations.py"), "unproved", str(target)], ROOT)
            rc2, _ = run(["tools/b", "build", "//cli:sha2cli"], target)
            rec["unproved_driver_rc"] = rc2
            if rc2 == 0:
                rec["tests"] = {}
                binary = str(target / "bazel-bin" / "cli" / "sha2cli")
                for t in TESTS:
                    rc3, text3 = run([sys.executable, "-I", str(ROOT / "tests" / t[0]), binary] + t[1:], ROOT)
                    lines = [l for l in text3.splitlines() if l.strip()]
                    rec["tests"][" ".join(t)] = {"rc": rc3, "summary": lines[-2:]}
        else:
            rec["tests"] = "code unchanged"
        run(["git", "checkout", "--", "."], target)
        out.open("a").write(json.dumps(rec) + "\n")
        print(bug, "proof rc", rc, flush=True)


if __name__ == "__main__":
    main()
