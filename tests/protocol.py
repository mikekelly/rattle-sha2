"""The sha2cli driver's protocol: malformed requests stop it with exit status 2, after
answering every request before them, and nothing else does. Its input is UTF-8 text, and a
line that is not valid UTF-8 is an input error, with exit status 1.

    python3 -I tests/protocol.py bazel-bin/cli/sha2cli

Each malformed line is sent between two well-formed ones. Among them: hex of odd length, a
digit that is not hex, a field missing or extra, two spaces, a trailing or leading space, an
unknown command or algorithm, SHA-256 with a command other than `sha`, `monte` and
`monte-alt` (it is one-shot only), `-` inside CHUNKS, a seed for `monte` that is not a digest's
length, and counts for `repeat` that are empty, signed, not decimal, or 10^9 and over. Lines that are not valid UTF-8 must stop the driver
with exit status 1 after one answer; valid UTF-8 that is not ASCII is merely malformed. It
also checks that empty lines are skipped, that the last line needs no newline, that hex
digits A to F may be upper or mixed case, that `-` and empty CHUNKS mean no bytes, and that `repeat` with a count of 0
hashes the empty message.
"""

import hashlib
import hmac
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402

GOOD = "sha 384 616263"
OUT = hashlib.sha384(b"abc").hexdigest()
EMPTY384 = hashlib.sha384(b"").hexdigest()
EMPTY512 = hashlib.sha512(b"").hexdigest()
EMPTY256 = hashlib.sha256(b"").hexdigest()


def malformed_lines():
    lines = []
    for command in ("sha 384", "sha 512", "stream 384", "steps 512", "reset 384", "monte 512",
                    "monte-alt 384", "hmac 384 00", "hmac 512 - "[:-1]):
        lines += [f"{command} 616", f"{command} 61626", f"{command} 6g", f"{command} 0x61",
                  f"{command} --", f"{command} - -"[: len(command) + 4] + "x"]
    lines += ["hmac 384 0b0 616263", "hmac 512 zz 61", "hmac 384 -- 61", "repeat 384 6 1",
              "repeat 512 zz 1", "stream 384 61:6", "stream 512 61::-", "steps 384 -:61",
              "reset 512 6162:g0"]
    lines += ["sha 384", "sha 384 61 62", "sha", "hmac 384 61", "hmac 512 61 62 63", "stream 384",
              "monte 384", "monte 384 61 62", "repeat 384 61", "repeat 384 61 1 1", "steps 384 61 62"]
    lines += ["stream 256 616263", "steps 256 61", "reset 256 61", "hmac 256 61 62",
              "repeat 256 61 1", "sha 256 616", "sha 256 6g", "sha 256", "sha 256 61 62",
              "monte 256 " + "00" * 31, "monte 256 " + "00" * 33, "monte 256 " + "00" * 48,
              "monte 256 -", "monte-alt 256 0", "sha 0256 616263", "sha 2560 616263"]
    lines += ["sha 3840 616263", "sha 38 616263", "SHA 384 616263",
              "sha384 616263", "hash 384 616263", "sha 384  616263", "sha  384 616263",
              "sha 384 616263 ", " sha 384 616263", "sha 384 616263\r", "x", " ", "512 sha 61"]
    lines += ["monte 512 00", "monte 384 -", "monte 384 " + "00" * 47, "monte 384 " + "00" * 49,
              "monte 384 " + "00" * 64, "monte 512 " + "00" * 48, "monte 512 " + "00" * 63]
    lines += ["repeat 384 61 ", "repeat 384 61 -1", "repeat 384 61 +1", "repeat 384 61 1.0",
              "repeat 384 61 0x10", "repeat 384 61 a", "repeat 384 61 1000000000",
              "repeat 384 61 4294967297", "repeat 384 61 99999999999"]
    return lines


def not_utf8_lines():
    """Lines that are not valid UTF-8: a stray continuation byte, 0xff, a truncated sequence,
    an overlong encoding, and a surrogate."""
    good = GOOD.encode()
    return [good[:8] + b"\xff" + good[9:], good[:8] + b"\x80" + good[9:], b"sha 384 \xc3",
            b"\xc0\xaf", b"sha 512 \xed\xa0\x80"]


def main():
    binary = sys.argv[1]
    failures = []
    bad = malformed_lines()
    for line in bad:
        status, out = driver.run(binary, [GOOD, line, GOOD])
        if status != 2 or out != [OUT]:
            failures.append((repr(line), "exit 2 after one answer", f"exit {status}, answers {out}"))
    for line in not_utf8_lines():
        status, out = driver.run_bytes(binary, GOOD.encode() + b"\n" + line + b"\n" + GOOD.encode() + b"\n")
        if status != 1 or out != [OUT]:
            failures.append((repr(line), "exit 1 after one answer", f"exit {status}, answers {out}"))
    status, out = driver.run_bytes(binary, f"{GOOD}\nsha 384 61é\n{GOOD}\n".encode("utf-8"))
    if status != 2 or out != [OUT]:
        failures.append(("UTF-8 that is not ASCII", "exit 2 after one answer", f"exit {status}, {out}"))
    # Well-formed edge cases.
    upper = bytes.fromhex("ABCDEF0A1B2C3D4E5F")
    checks = [
        (["", GOOD, "", "", "sha 384 ABCDEF0A1B2C3D4E5F", "hmac 512 ABCDEF aBcDeF"],
         [OUT, hashlib.sha384(upper).hexdigest(),
          hmac.new(bytes.fromhex("abcdef"), bytes.fromhex("abcdef"), hashlib.sha512).hexdigest()],
         "empty lines, and upper-case and mixed-case hex"),
        (["sha 384 -", "sha 512 -", "stream 384 ", "stream 512 :", "repeat 384 616263 0",
          "steps 384 ::61", "hmac 384 - -"],
         [EMPTY384, EMPTY512, EMPTY384, EMPTY512, EMPTY384,
          " ".join([EMPTY384, EMPTY384, hashlib.sha384(b"a").hexdigest()]),
          hmac.new(b"", b"", hashlib.sha384).hexdigest()],
         "no bytes, by - and by empty CHUNKS, and repeat 0"),
        (["sha 256 -", "sha 256 616263", "sha 256 ABCDEF0A1B2C3D4E5F"],
         [EMPTY256, hashlib.sha256(b"abc").hexdigest(), hashlib.sha256(upper).hexdigest()],
         "SHA-256: no bytes, abc, and upper-case hex"),
    ]
    for lines, want, name in checks:
        status, out = driver.run(binary, lines)
        if status != 0 or out != want:
            failures.append((name, f"exit 0, {want}", f"exit {status}, {out}"))
    proc = subprocess.run([binary], input=GOOD, capture_output=True, text=True)
    if proc.returncode != 0 or proc.stdout != OUT + "\n":
        failures.append(("no final newline", "exit 0 and one answer", f"exit {proc.returncode}, {proc.stdout!r}"))
    status, out = driver.run(binary, [])
    if status != 0 or out != []:
        failures.append(("empty input", "exit 0", f"exit {status}, {out}"))
    for n, w, g in failures[:10]:
        print(f"FAIL {n}\n  want {w}\n  got  {g}")
    print(f"{len(bad) + 1} malformed requests each stopped the driver with exit status 2; "
          f"{len(not_utf8_lines())} lines that are not UTF-8 each stopped it with exit status 1; "
          f"{len(checks) + 2} groups of well-formed edge cases; {len(failures)} failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
