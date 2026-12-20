"""Runs the sha2cli driver: one request per line in, one answer per line out."""

import subprocess


def run(binary, lines):
    """Sends the lines, and returns the exit status and the lines printed."""
    proc = subprocess.run([binary], input="".join(line + "\n" for line in lines),
                          capture_output=True, text=True)
    return proc.returncode, proc.stdout.splitlines()


def run_bytes(binary, data):
    """Sends raw bytes, and returns the exit status and the lines printed."""
    proc = subprocess.run([binary], input=data, capture_output=True)
    return proc.returncode, proc.stdout.decode().splitlines()


def answers(binary, lines):
    """Answers to well-formed requests: one line each, and exit status 0."""
    status, out = run(binary, lines)
    if status != 0:
        raise SystemExit(f"FAIL: the driver exited with status {status} on well-formed input")
    if len(out) != len(lines):
        raise SystemExit(f"FAIL: {len(lines)} requests but {len(out)} answers")
    return out


def hx(data):
    """Bytes as the protocol's hex, `-` for none."""
    return data.hex() if data else "-"


def pieces(data, rng):
    """Splits data at random points into 1 to 6 pieces, some of them empty."""
    cuts = sorted(rng.randint(0, len(data)) for _ in range(rng.randint(0, 5)))
    bounds = [0] + cuts + [len(data)]
    return [data[a:b] for a, b in zip(bounds, bounds[1:])]


def chunks(parts):
    """Pieces as the protocol's CHUNKS: hex split by `:`, each possibly empty."""
    return ":".join(p.hex() for p in parts)


def digest(line, alg):
    """The driver's answer, which must be exactly one whole digest in lowercase hex (64 digits
    for 256, 96 for 384, 128 for 512), before a test compares a truncation of it."""
    size = {"256": 64, "384": 96, "512": 128}[alg]
    if len(line) != size or any(c not in "0123456789abcdef" for c in line):
        raise SystemExit(f"FAIL: the answer {line[:140]!r} is not {size} lowercase hex digits")
    return line


def check(name, lines, wanted, out, labels):
    """Compares answers with wanted ones; prints a summary, exits 1 at any mismatch."""
    if not len(lines) == len(wanted) == len(out) == len(labels):
        raise SystemExit(f"FAIL: {len(lines)} requests, {len(wanted)} answers wanted, "
                         f"{len(out)} given, {len(labels)} labels")
    bad = [(label, line, w, o) for label, line, w, o in zip(labels, lines, wanted, out) if w != o]
    for label, line, w, o in bad[:10]:
        print(f"FAIL {label}: {line[:100]}\n  want {w[:140]}\n  got  {o[:140]}")
    print(f"{name}: {len(lines) - len(bad)} of {len(lines)} requests agree")
    if bad:
        raise SystemExit(1)
