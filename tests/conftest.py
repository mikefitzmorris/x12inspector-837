"""Fixture builder.

The good file is assembled programmatically rather than pasted, because the
ISA has fixed-width elements and a hand-typed one is almost always a character
off -- which would make every test pass for the wrong reason.
"""

import pytest


def isa(
    control: str = "000000001",
    sender: str = "SUBMITTERID",
    receiver: str = "RECEIVERID",
) -> str:
    fields = [
        "ISA",
        "00",
        " " * 10,
        "00",
        " " * 10,
        "ZZ",
        f"{sender:<15}",
        "ZZ",
        f"{receiver:<15}",
        "260701",
        "1200",
        "^",
        "00501",
        f"{control:>9}",
        "0",
        "T",
        ":",
    ]
    return "*".join(fields) + "~"


BODY = [
    "GS*HC*SENDERCODE*RECEIVERCODE*20260701*1200*1*X*005010X222A1",
    "ST*837*0001*005010X222A1",
    "BHT*0019*00*0123*20260701*1200*CH",
    "NM1*41*2*PILGRIM BILLING SERVICE*****46*SUBMITTERID",
    "PER*IC*BILLING DEPT*TE*5045551212",
    "NM1*40*2*STATE MEDICAID*****46*RECEIVERID",
    "HL*1**20*1",
    "NM1*85*2*RIVERBEND HOME HEALTH*****XX*1234567893",
    "N3*100 MAIN ST",
    "N4*NEW ORLEANS*LA*70119",
    "REF*EI*720000000",
    "HL*2*1*22*0",
    "SBR*P*18*******MC",
    "NM1*IL*1*SMITH*JOHN****MI*A12345678",
    "N3*200 OAK ST",
    "N4*NEW ORLEANS*LA*70118",
    "DMG*D8*19500115*M",
    "NM1*PR*2*STATE MEDICAID*****PI*MCD01",
    "CLM*PAT001-01*450.00***12:B:1*Y*A*Y*Y",
    "DTP*434*RD8*20260601-20260630",
    "HI*ABK:I5030",
    "LX*1",
    "SV1*HC:G0299*150.00*UN*2***1",
    "DTP*472*D8*20260602",
    "LX*2",
    "SV1*HC:G0151*300.00*UN*4***1",
    "DTP*472*D8*20260609",
]

# ST..SE inclusive: the ST line, everything after it, and the SE itself.
SEGMENT_COUNT = len(BODY) - 1 + 1  # drop GS, add SE


def build(
    body: list[str] | None = None,
    *,
    se_count: int | None = None,
    isa_control: str = "000000001",
    iea_control: str | None = None,
    newlines: bool = True,
    terminate: bool = True,
) -> str:
    body = list(BODY if body is None else body)
    count = se_count if se_count is not None else (len(body) - 1 + 1)
    segments = [
        isa(isa_control),
        *body,
        f"SE*{count}*0001",
        "GE*1*1",
        f"IEA*1*{iea_control or isa_control}",
    ]
    text = segments[0] + ("\n" if newlines else "")
    for segment in segments[1:]:
        text += segment + "~" + ("\n" if newlines else "")
    if not terminate:
        text = text.rstrip("\n")[:-1]
    return text


@pytest.fixture
def good_file(tmp_path):
    path = tmp_path / "good.837"
    path.write_text(build(), encoding="ascii")
    return path


@pytest.fixture
def write(tmp_path):
    def _write(name: str, content: str | bytes):
        path = tmp_path / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="latin-1")
        return path

    return _write
