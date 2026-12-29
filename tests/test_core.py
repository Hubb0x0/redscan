from redscan.core.findings import Finding, Severity
from redscan.core.target import Scope, points_from_form, points_from_url, split_url
from redscan.payloads.signatures import match_lfi, match_sql_error


def test_severity_ordering():
    assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO
    assert Severity.from_str("high") is Severity.HIGH


def test_split_url_and_points():
    base, query = split_url("https://ex.com/p?a=1&b=2")
    assert base == "https://ex.com/p"
    assert query == [("a", "1"), ("b", "2")]

    points = points_from_url("https://ex.com/p?a=1&b=2")
    assert {p.param for p in points} == {"a", "b"}
    assert all(p.method == "GET" and p.place == "query" for p in points)


def test_injection_point_mutate_get():
    (pa,) = [p for p in points_from_url("https://ex.com/p?a=1") if p.param == "a"]
    url, params, data = pa.mutate("X")
    assert url == "https://ex.com/p"
    assert params == {"a": "X"}
    assert data == {}

    url, params, data = pa.mutate("X", append=True)
    assert params == {"a": "1X"}


def test_points_from_form_post():
    points = points_from_form("https://ex.com/login", "POST", {"user": "u", "pw": "p"})
    assert {p.param for p in points} == {"user", "pw"}
    p = points[0]
    _url, _params, data = p.mutate("X")
    assert p.method == "POST"
    assert "X" in data.values()


def test_scope():
    scope = Scope.from_seed("https://site.com/", include_subdomains=True)
    assert scope.in_scope("https://site.com/x")
    assert scope.in_scope("https://api.site.com/x")
    assert not scope.in_scope("https://evil.com/x")

    strict = Scope.from_seed("https://site.com/", include_subdomains=False)
    assert not strict.in_scope("https://api.site.com/x")


def test_finding_dedup_and_dict():
    f = Finding(module="sqli", name="x", severity=Severity.HIGH, url="u", parameter="p")
    assert f.to_dict()["severity"] == "High"
    assert f.dedup_key() == ("sqli", "x", "u", "p", "GET")


def test_sql_error_signatures():
    assert match_sql_error("you have an error in your SQL syntax near")[0] == "Generic"
    assert match_sql_error("ORA-00933: SQL command not properly ended")[0] == "Oracle"
    assert match_sql_error("totally fine page") is None


def test_lfi_signatures():
    assert match_lfi("root:x:0:0:root:/root:/bin/bash")
    assert match_lfi("nothing here") is None
