# x12probe

**Find where an X12 837 claim file breaks.**

Point it at a directory of 837s and it tells you, by line and byte offset,
which files are structurally broken and where. It does not tell you whether a
claim will be paid.

[![ci](https://github.com/OWNER/x12probe/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/x12probe/actions/workflows/ci.yml)

```
$ x12probe check inbox/ --quiet

FATAL  inbox/20260701_batch3.837
      bytes=1284119  segments=28402  transaction_sets=1  claims=903  service_lines=2841

 severity  code    location                        finding
 FATAL     ENV030  line 24193, ST #24188, byte …   Transaction set opened at line 3 was
                                                   never closed by an SE.
                                                   The file ends mid-transaction. This
                                                   is the breakage point.
```

## The problem this solves

When a batch fails at a clearinghouse, the rejection usually says something
like `999 - IK3 segment error` and gives you a segment position. Meanwhile the
file itself is one long line of tildes. Finding the actual break means counting
segments by hand or opening a 40 MB file in an editor that will not open it.

This gives you the line, the byte offset, the segment, and a plain sentence
about what is wrong.

## What it checks

Run `x12probe codes` for the full list. In summary:

**Encoding and bytes** — UTF-8 BOMs before the ISA, characters outside the X12
set (smart quotes and accented names that survived a copy-paste), NUL bytes and
other control characters from partial writes.

**Delimiters** — read from the fixed-width ISA by position rather than guessed,
so files using `|` or `\x1e` work. Flags delimiters that collide with each
other or with line endings.

**Envelope integrity** — ISA/IEA, GS/GE, and ST/SE pairing and nesting;
envelopes opened and never closed; trailers with no header; interchanges
concatenated without closing the first.

**Control numbers** — ISA13 vs IEA02, GS06 vs GE02, ST02 vs SE02, plus
duplicate control numbers within the file, which is the usual reason a payer
silently discards the second interchange.

**Declared counts** — IEA01, GE01, and SE01 against what the file actually
contains. A wrong SE01 almost always means segments were added or removed after
generation.

**Truncation** — a file that does not end on a segment terminator, or that ends
with an envelope still open. This is the most common real-world failure and the
tool names the exact segment where the file stops.

**HL hierarchy** — HL01 incrementing from 1, HL02 pointing at a parent that
exists, HL04 declaring children that actually appear. An orphaned loop is fatal:
the receiver cannot attribute the claim to a provider.

**Amount arithmetic** — CLM02 against the sum of its service line charges
(SV102, SV203, SV302). Claims with no service lines at all.

## What it deliberately does not check

This is a file integrity tool, not a claim scrubber. It has no opinion on:

- whether a claim is payable, or would be denied
- medical necessity, coverage, eligibility, or authorization
- code validity — whether a CPT, HCPCS, ICD-10, or NDC code exists or is current
- payer-specific edits, companion guide rules, or timely filing
- implementation guide conformance beyond structure (situational element
  requirements, code list membership, required loop presence)

A file can pass every check here and still be rejected by the payer. It can
also fail here and describe a perfectly reasonable claim. The two questions are
independent, and conflating them is how integrity problems get misdiagnosed as
billing problems for a week.

If you need conformance validation against the TR3, that is a different tool
and usually a licensed one.

## Install and use

```bash
pip install -e ".[dev]"

x12probe check samples/clean.837            # exits 0
x12probe check samples/                     # every file in a tree
x12probe check inbox/ --quiet               # only files with findings
x12probe check inbox/ --json                # for a pipeline
x12probe codes                              # what it checks
```

Exit code is 1 when any finding reaches the `--fail-on` threshold (default
`error`), so it drops into a pre-submission gate:

```bash
x12probe check outbox/ --fail-on error || { echo "not transmitting"; exit 1; }
```

## Severity

| level | meaning |
| --- | --- |
| `FATAL` | the file cannot be reliably parsed past this point |
| `ERROR` | the file is internally inconsistent and will likely be rejected |
| `WARNING` | legal but fragile, or a likely mistake |
| `INFO` | worth knowing |

## Samples

`samples/` contains one clean 837P and three broken ones — amount drift, a
truncated transmission, and an orphaned HL loop with a bad segment count. CI
asserts that the clean file passes and the broken ones fail, so the samples
cannot silently rot.

All sample data is synthetic. **Do not commit real claim files** — they are PHI.
`.gitignore` blocks `inbox/` and `*.edi` by default.

## Notes on scope

Only the 837 hierarchy and amount checks are transaction-specific. Everything in
`envelope.py` and `tokenize.py` is transaction-agnostic and would apply equally
to an 835, 270, or 834; adding those means adding a checks module, not touching
the parser.

## License

MIT.
