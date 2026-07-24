from conftest import BODY, build
from x12probe import probe


def codes(report):
    return {f.code for f in report.findings}


def find(report, code):
    return next(f for f in report.findings if f.code == code)


def swap(old, new):
    return [line.replace(old, new) for line in BODY]


# --- HL hierarchy -------------------------------------------------------


def test_orphaned_hl_parent_is_fatal(write):
    body = swap("HL*2*1*22*0", "HL*2*7*22*0")
    report = probe(write("orphan.837", build(body=body)))
    finding = find(report, "HL004")
    assert finding.severity.label == "FATAL"
    assert "'7'" in finding.message


def test_hl_ids_must_increment(write):
    body = swap("HL*2*1*22*0", "HL*5*1*22*0")
    report = probe(write("gap.837", build(body=body)))
    assert "HL002" in codes(report)
    assert "expected 2" in find(report, "HL002").message


def test_duplicate_hl_id(write):
    body = swap("HL*2*1*22*0", "HL*1*1*22*0")
    report = probe(write("dupe.837", build(body=body)))
    assert "HL003" in codes(report)


def test_declared_child_that_never_appears(write):
    body = swap("HL*2*1*22*0", "HL*2*1*22*1")
    report = probe(write("nochild.837", build(body=body)))
    assert "HL006" in codes(report)
    assert "subscriber" in find(report, "HL006").message


def test_unknown_hl_level_code_is_a_warning(write):
    body = swap("HL*2*1*22*0", "HL*2*1*99*0")
    report = probe(write("level.837", build(body=body)))
    assert find(report, "HL005").severity.label == "WARNING"


def test_billing_provider_with_children_is_clean(good_file):
    assert "HL006" not in codes(probe(good_file))


# --- amounts ------------------------------------------------------------


def test_claim_total_must_equal_service_lines(write):
    body = swap("CLM*PAT001-01*450.00", "CLM*PAT001-01*500.00")
    report = probe(write("amt.837", build(body=body)))
    finding = find(report, "AMT003")
    assert "off by 50.00" in finding.message
    assert "service line(s) sum to 450.00" in finding.message


def test_non_numeric_claim_amount(write):
    body = swap("CLM*PAT001-01*450.00", "CLM*PAT001-01*FOUR FIFTY")
    report = probe(write("amt.837", build(body=body)))
    assert "AMT001" in codes(report)


def test_non_numeric_service_line_amount(write):
    body = swap("SV1*HC:G0299*150.00", "SV1*HC:G0299*ONE FIFTY")
    report = probe(write("amt.837", build(body=body)))
    assert "AMT004" in codes(report)


def test_claim_with_no_service_lines(write):
    body = [
        line
        for line in BODY
        if not line.startswith(("LX*", "SV1*", "DTP*472"))
    ]
    report = probe(write("noline.837", build(body=body)))
    assert "AMT002" in codes(report)


def test_institutional_sv2_lines_are_summed(write):
    body = [
        line.replace("SV1*HC:G0299*150.00*UN*2***1", "SV2*0550*HC:G0299*150.00*UN*2")
        .replace("SV1*HC:G0151*300.00*UN*4***1", "SV2*0550*HC:G0151*300.00*UN*4")
        for line in BODY
    ]
    report = probe(write("inst.837", build(body=body)))
    assert "AMT003" not in codes(report)
    assert probe(write("inst2.837", build(body=body))).stats["service_lines"] == 2


def test_amount_finding_states_it_is_arithmetic_only(write):
    body = swap("CLM*PAT001-01*450.00", "CLM*PAT001-01*500.00")
    report = probe(write("amt.837", build(body=body)))
    assert "not that the amount is wrong" in find(report, "AMT003").hint


def test_multiple_claims_are_tracked_independently(write):
    second = [
        "CLM*PAT002-01*100.00***12:B:1*Y*A*Y*Y",
        "LX*1",
        "SV1*HC:G0299*75.00*UN*1***1",
    ]
    body = BODY + second
    report = probe(write("two.837", build(body=body)))
    amt = [f for f in report.findings if f.code == "AMT003"]
    assert len(amt) == 1
    assert "PAT002-01" in amt[0].message
