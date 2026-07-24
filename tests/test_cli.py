import json

from typer.testing import CliRunner

from conftest import BODY, build
from x12probe.cli import app

runner = CliRunner()


def test_clean_file_exits_zero(good_file):
    result = runner.invoke(app, ["check", str(good_file)])
    assert result.exit_code == 0
    assert "OK" in result.stdout


def test_error_file_exits_one(write):
    path = write("bad.837", build(se_count=99))
    assert runner.invoke(app, ["check", str(path)]).exit_code == 1


def test_fail_on_threshold_is_respected(write):
    """An ERROR-only file passes a fatal-only gate."""
    path = write("bad.837", build(se_count=99))
    assert runner.invoke(app, ["check", str(path), "--fail-on", "fatal"]).exit_code == 0


def test_bad_threshold_is_rejected(good_file):
    result = runner.invoke(app, ["check", str(good_file), "--fail-on", "loud"])
    assert result.exit_code == 2


def test_json_output_is_parseable(write):
    path = write("bad.837", build(se_count=99))
    result = runner.invoke(app, ["check", str(path), "--json"])
    payload = json.loads(result.stdout)
    assert payload[0]["findings"][0]["code"] == "CNT032"
    assert payload[0]["findings"][0]["line"] > 0


def test_directory_is_walked(tmp_path):
    (tmp_path / "a.837").write_text(build())
    (tmp_path / "b.837").write_text(build(se_count=99))
    result = runner.invoke(app, ["check", str(tmp_path), "--json"])
    assert len(json.loads(result.stdout)) == 2


def test_quiet_hides_clean_files(tmp_path):
    (tmp_path / "a.837").write_text(build())
    (tmp_path / "b.837").write_text(build(se_count=99))
    result = runner.invoke(app, ["check", str(tmp_path), "--quiet"])
    assert "a.837" not in result.stdout
    assert "b.837" in result.stdout


def test_no_matching_files(tmp_path):
    assert runner.invoke(app, ["check", str(tmp_path / "empty")]).exit_code != 0


def test_codes_command_lists_checks():
    result = runner.invoke(app, ["codes"])
    assert result.exit_code == 0
    assert "AMT003" in result.stdout
    assert "payable" in result.stdout


def test_multiple_claims_report_separately(write):
    body = BODY + [
        "CLM*PAT002-01*100.00***12:B:1*Y*A*Y*Y",
        "LX*1",
        "SV1*HC:G0299*75.00*UN*1***1",
    ]
    path = write("two.837", build(body=body))
    payload = json.loads(runner.invoke(app, ["check", str(path), "--json"]).stdout)
    assert sum(1 for f in payload[0]["findings"] if f["code"] == "AMT003") == 1
