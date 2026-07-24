from conftest import BODY, build, isa
from x12probe import probe
from x12probe.tokenize import UnreadableFile, decode, sniff, split_segments


def codes(report):
    return {f.code for f in report.findings}


def find(report, code):
    return next(f for f in report.findings if f.code == code)


# --- tokenizing ---------------------------------------------------------


def test_delimiters_are_read_from_fixed_isa_positions():
    delimiters, offset = sniff(build())
    assert (delimiters.element, delimiters.component) == ("*", ":")
    assert (delimiters.repetition, delimiters.segment) == ("^", "~")
    assert offset == 0


def test_non_standard_delimiters_are_honored():
    text = build().replace("*", "|").replace("~", "\x1e")
    delimiters, _ = sniff(text)
    assert delimiters.element == "|"
    assert delimiters.segment == "\x1e"


def test_missing_isa_is_unreadable():
    try:
        sniff("GS*HC*A*B*20260701*1200*1*X*005010X222A1~")
    except UnreadableFile as exc:
        assert "No ISA segment" in str(exc)
    else:
        raise AssertionError("expected UnreadableFile")


def test_short_isa_reports_its_offset():
    try:
        sniff(isa()[:40])
    except UnreadableFile as exc:
        assert exc.byte_offset == 0
        assert "truncated" in str(exc)
    else:
        raise AssertionError("expected UnreadableFile")


def test_segments_carry_line_numbers_and_offsets():
    text = build()
    delimiters, start = sniff(text)
    segments, remainder = split_segments(text, delimiters, start)
    assert remainder == ""
    assert segments[0].id == "ISA"
    assert segments[1].id == "GS"
    assert segments[1].line == 2
    assert text[segments[1].byte_offset : segments[1].byte_offset + 2] == "GS"


def test_files_without_line_breaks_still_parse():
    text = build(newlines=False)
    delimiters, start = sniff(text)
    segments, _ = split_segments(text, delimiters, start)
    assert [s.id for s in segments][:3] == ["ISA", "GS", "ST"]
    assert all(s.line == 1 for s in segments)


def test_decode_preserves_byte_offsets():
    data = "ISA".encode("latin-1") + bytes([0xE9]) + b"REST"
    assert len(decode(data)) == len(data)


# --- envelope -----------------------------------------------------------


def test_clean_file_has_no_findings(good_file):
    report = probe(good_file)
    assert report.findings == []
    assert report.stats["claims"] == 1
    assert report.stats["service_lines"] == 2


def test_wrong_se_count_is_located(write):
    report = probe(write("bad.837", build(se_count=99)))
    assert "CNT032" in codes(report)
    finding = find(report, "CNT032")
    assert "declares 99" in finding.message
    assert finding.location.line is not None


def test_control_number_mismatch(write):
    report = probe(write("bad.837", build(iea_control="000000002")))
    assert "CTL020" in codes(report)


def test_truncated_file_names_the_open_envelope(write):
    truncated = build().split("CLM*")[0]
    report = probe(write("truncated.837", truncated))
    assert {"ENV030", "ENV031", "ENV032"} <= codes(report)
    assert "breakage point" in find(report, "ENV030").hint


def test_file_not_ending_on_terminator(write):
    report = probe(write("cut.837", build(terminate=False)))
    assert "TRN050" in codes(report)


def test_missing_group_trailer(write):
    """Dropping the GE means the IEA closes an interchange with a group open."""
    text = build().replace("GE*1*1~\n", "")
    report = probe(write("bad.837", text))
    assert "ENV022" in codes(report)
    assert "still open" in find(report, "ENV022").message


def test_duplicate_interchange_control_numbers(write):
    report = probe(write("dupe.837", build() + build()))
    assert "CTL040" in codes(report)


def test_utf8_bom_is_flagged(write):
    report = probe(write("bom.837", b"\xef\xbb\xbf" + build().encode("ascii")))
    assert "ENC001" in codes(report)
    assert find(report, "ENC001").location.byte_offset == 0


def test_non_ascii_byte_is_located(write):
    text = build().replace("SMITH", "SM\u00cdTH")
    report = probe(write("accent.837", text))
    finding = find(report, "ENC002")
    assert finding.location.byte_offset > 0


def test_nul_byte_is_fatal(write):
    data = build().encode("ascii")
    corrupted = data[:400] + b"\x00" + data[400:]
    report = probe(write("nul.837", corrupted))
    assert find(report, "ENC003").severity.label == "FATAL"


def test_empty_file(write):
    report = probe(write("empty.837", ""))
    assert "IO002" in codes(report)


def test_not_an_x12_file(write):
    report = probe(write("invoice.pdf", "%PDF-1.4\nnot edi at all\n"))
    assert "TOK001" in codes(report)


def test_findings_are_ordered_by_position(write):
    text = build(se_count=99, iea_control="000000002")
    report = probe(write("two.837", text))
    offsets = [
        f.location.byte_offset for f in report.findings if f.location.byte_offset
    ]
    assert offsets == sorted(offsets)


def test_leading_whitespace_before_isa(write):
    report = probe(write("lead.837", "\n\n" + build()))
    assert "TOK002" in codes(report)


def test_st_outside_group(write):
    body = [line for line in BODY if not line.startswith("GS*")]
    text = build(body=body)
    report = probe(write("nogs.837", text))
    assert "ENV026" in codes(report)
