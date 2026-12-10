"""Offline checker for one TLSA presentation line."""

import sys


def evaluate_bytes(data: bytes) -> tuple:
    def error(name: str) -> tuple:
        return (1, "error " + name + "\n", "")

    if len(data) > 65536:
        return error("too-large")
    if b"\0" in data:
        return error("bad-encoding")
    try:
        line = data.decode("utf-8")
    except UnicodeDecodeError:
        return error("bad-encoding")
    if line.endswith("\r\n"):
        line = line[:-2]
    elif line.endswith(("\r", "\n")):
        line = line[:-1]
    if "\r" in line or "\n" in line:
        return error("extra-line")

    position = 0
    values = []
    for field in ("usage", "selector", "matching"):
        while position < len(line) and line[position] in " \t":
            position += 1
        start = position
        while position < len(line) and line[position] not in " \t":
            position += 1
        token = line[start:position]
        if not 1 <= len(token) <= 3 or any(c not in "0123456789" for c in token):
            return error("bad-" + field)
        value = int(token)
        if value > 255:
            return error("bad-" + field)
        values.append(value)

    digits = []
    for char in line[position:]:
        if char in " \t":
            continue
        if char not in "0123456789abcdefABCDEF":
            return error("bad-hex")
        digits.append(char)
    if len(digits) % 2:
        return error("bad-hex")
    if len(digits) > 32768:
        return error("too-large")

    usage, selector, matching = values
    registries = (("PKIX-TA", "PKIX-EE", "DANE-TA", "DANE-EE"),
                  ("Cert", "SPKI", "C509"), ("Full", "SHA2-256", "SHA2-512"))
    private = ("PrivCert", "PrivSel", "PrivMatch")
    fields = ("usage", "selector", "matching")
    lines = []
    infos = []
    for field, value, names, private_name in zip(fields, values, registries, private):
        if value < len(names):
            name = names[value]
        elif value == 255:
            name = private_name
            infos.append("info private-" + field)
        else:
            name = "unassigned"
            infos.append("info unassigned-" + field)
        lines.append(f"{field} {value} {name}")
    length = len(digits) // 2
    lines.append(f"association-bytes {length}")
    lines.extend(infos)
    if matching == 0 and length == 0:
        lines.append("error empty-data")
    elif (matching == 1 and length != 32) or (matching == 2 and length != 64):
        lines.append("error hash-length")
    return (1 if lines[-1].startswith("error ") else 0, "\n".join(lines) + "\n", "")


def main(argv: list = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) == 1 and argv[0] in ("--help", "-h"):
        sys.stdout.write("usage: tlsa-rr-check <file>\n")
        return 0
    if (len(argv) != 1 or not argv[0] or argv[0].startswith("-")
            or any(char in argv[0] for char in "\n\r\0")):
        sys.stderr.write("tlsa-rr-check: usage error\n")
        return 2
    try:
        with open(argv[0], "rb") as source:
            data = source.read(65537)
    except OSError:
        sys.stderr.write("tlsa-rr-check: unreadable\n")
        return 2
    code, stdout, stderr = evaluate_bytes(data)
    sys.stdout.write(stdout)
    sys.stderr.write(stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
