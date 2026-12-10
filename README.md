A TLSA presentation line is four fields, and a SHA-256 association is 32 bytes.

![Checks](https://github.com/bde-labs/tlsa-rr-check/actions/workflows/checks.yml/badge.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-green)
![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/tlsa-rr-check tlsa-rr-check samples/clean-tlsa.txt
pipx install git+https://github.com/bde-labs/tlsa-rr-check
python3 -B -m tlsa_rr_check samples/clean-tlsa.txt
```

The last command prints:

```text
usage 3 DANE-EE
selector 1 SPKI
matching 1 SHA2-256
association-bytes 32
```

## What it checks

The checker validates the three numeric fields and hexadecimal association, reports registry names and unassigned or private values, and checks the association length for matching types 0, 1, and 2. RFC 1035 section 5.1 was re-read: only tab and space are removed from the association.

## Scope and non-goals

The input is one saved presentation line without an owner, TTL, class, or record type. The checker does not query DNS, open sockets, parse certificates, decode C509, or hash certificates. Selector 2's IANA reference is the draft name `RFC-ietf-cose-cbor-encoded-cert-21`; the draft was not opened. Rejected erratum 3594 is not applied.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
