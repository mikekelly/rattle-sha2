"""Reads NIST CAVP .rsp files out of the zips in testdata/cavp."""

import os
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ZIPS = [os.path.join(HERE, "..", "testdata", "cavp", name)
        for name in ("shabytetestvectors.zip", "hmactestvectors.zip")]


def rsp(name):
    """Yields each record of one .rsp file as a dict, with the section header, such as
    [L=48], merged in under its name."""
    for path in ZIPS:
        with zipfile.ZipFile(path) as z:
            found = [n for n in z.namelist() if n == name or n.endswith("/" + name)]
            if found:
                text = z.read(found[0]).decode()
                break
    else:
        raise FileNotFoundError(name)
    header, record = {}, {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and "=" in line:
            if record:
                yield {**header, **record}
                record = {}
            key, value = line[1:-1].split("=", 1)
            header[key.strip()] = value.strip()
        elif "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            record[key.strip()] = value.strip()
        elif not line and record:
            yield {**header, **record}
            record = {}
    if record:
        yield {**header, **record}


def message(record):
    """The message bytes; a record with Len = 0 lists one placeholder byte."""
    data = bytes.fromhex(record["Msg"])
    if "Len" in record:
        return data[: int(record["Len"]) // 8]
    return data
