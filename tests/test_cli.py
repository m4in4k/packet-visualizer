import json

import pytest
from scapy.all import Ether, IP, UDP, wrpcap

from packetviz.cli import main


def test_analyze_prints_records_as_json(tmp_path, capsys):
    path = tmp_path / "one.pcap"
    wrpcap(str(path), [Ether() / IP(dst="192.0.2.20") / UDP()])

    main(["analyze", str(path)])

    assert len(json.loads(capsys.readouterr().out)) == 1


def test_analyze_missing_file_shows_clear_error(tmp_path):
    with pytest.raises(SystemExit) as stopped:
        main(["analyze", str(tmp_path / "missing.pcap")])

    assert str(stopped.value).startswith("Error: cannot read")


@pytest.mark.parametrize("content", [b"", b"this is not a packet capture"])
def test_analyze_invalid_file_shows_clear_error(tmp_path, content):
    path = tmp_path / "bad.pcap"
    path.write_bytes(content)

    with pytest.raises(SystemExit) as stopped:
        main(["analyze", str(path)])

    assert str(stopped.value).startswith("Error: cannot read")


def test_capture_unknown_interface_shows_clear_error():
    with pytest.raises(SystemExit) as stopped:
        main(["capture", "999999"])

    assert str(stopped.value).startswith("Error:")


@pytest.mark.parametrize("command", [[], ["capture"], ["analyze"]])
def test_help(command, capsys):
    with pytest.raises(SystemExit) as stopped:
        main([*command, "--help"])

    assert stopped.value.code == 0
    assert "usage: packetviz" in capsys.readouterr().out
