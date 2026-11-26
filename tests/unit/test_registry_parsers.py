from pathlib import Path

from phantom.registry.parsers import parse_output

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "tools"


def test_parse_real_recorded_fixtures():
    nmap_res = parse_output("nmap_xml", (FIX / "nmap_loopback.xml").read_text(encoding="utf-8"))
    assert "parse_error" not in nmap_res
    assert nmap_res["hosts"][0]["addresses"][0]["addr"] == "127.0.0.1"
    assert len(nmap_res["hosts"][0]["ports"]) == 2

    dig_res = parse_output("dig_text", (FIX / "dig_output.txt").read_text(encoding="utf-8"))
    assert dig_res["status"] == "NOERROR"
    assert len(dig_res["records"]) >= 1

    re_res = parse_output("readelf_text", (FIX / "readelf_ls.txt").read_text(encoding="utf-8"))
    assert "ELF64" in re_res["header"]["Class"]
    assert len(re_res["sections"]) > 5

    sh_res = parse_output("sha256sum_text", (FIX / "sha256sum_ls.txt").read_text(encoding="utf-8"))
    assert len(sh_res["hashes"]) == 1 and len(sh_res["hashes"][0]["sha256"]) == 64

    ex_res = parse_output("exiftool_json", (FIX / "exiftool_ls.json").read_text(encoding="utf-8"))
    assert len(ex_res["files"]) == 1

    fls_res = parse_output("fls_bodyfile", (FIX / "fls_bodyfile.txt").read_text(encoding="utf-8"))
    assert fls_res["count"] >= 5

    y_res = parse_output("yara_text", (FIX / "yara_matches.txt").read_text(encoding="utf-8"))
    assert y_res["match_count"] >= 1

    ts_res = parse_output("tshark_json", (FIX / "tshark_output.json").read_text(encoding="utf-8"))
    assert ts_res["packet_count"] >= 1

    curl_res = parse_output("curl_headers", (FIX / "curl_headers.txt").read_text(encoding="utf-8"))
    assert curl_res["final_status"] >= 200


def test_parsers_reject_xml_bombs_and_never_crash_on_garbage():
    bomb = '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><nmaprun>&lol2;</nmaprun>'
    res = parse_output("nmap_xml", bomb)
    assert "parse_error" in res

    for pname in ("nmap_xml", "tshark_json", "nikto_json", "dig_text", "readelf_text", "sha256sum_text", "exiftool_json", "curl_headers"):
        out = parse_output(pname, "\x00<<<INVALID GARBAGE>>>{{{[[[")
        assert isinstance(out, dict)
