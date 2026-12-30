import os
import sys
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import access_review  # noqa: E402
import log_detect  # noqa: E402

S = os.path.join(os.path.dirname(__file__), "..", "samples")


def lines(name):
    with open(os.path.join(S, name)) as f:
        return f.readlines()


def test_brute_force_with_success_is_high():
    found = log_detect.detect_auth(log_detect.parse_auth(lines("auth.log")))
    bf = [f for f in found if f["technique"] == "T1110.001"]
    assert len(bf) == 1 and bf[0]["severity"] == "high" and "jsmith" in bf[0]["detail"]


def test_password_spraying_detected():
    found = log_detect.detect_auth(log_detect.parse_auth(lines("auth.log")))
    assert any(f["type"] == "Password spraying" and "198.51.100.23" in f["detail"] for f in found)


def test_single_typo_is_not_flagged():
    found = log_detect.detect_auth(log_detect.parse_auth(lines("auth.log")))
    assert not any("10.0.4.30" in f["detail"] for f in found)


def test_slow_failures_outside_window_are_not_brute_force():
    # Five failures, but ten minutes apart overall: more than the 5 minute window.
    slow = [f"2026-01-01T09:{m:02d}:00 login fail user=bob ip=203.0.113.9" for m in (0, 2, 4, 6, 8)]
    slow += ["2026-01-01T09:20:00 login fail user=bob ip=203.0.113.9"]
    found = log_detect.detect_auth(log_detect.parse_auth(slow))
    assert found == []


def test_five_fast_failures_are_brute_force_without_success():
    fast = [f"2026-01-01T09:00:{s:02d} login fail user=bob ip=203.0.113.9" for s in (0, 10, 20, 30, 40)]
    found = log_detect.detect_auth(log_detect.parse_auth(fast))
    assert len(found) == 1 and found[0]["severity"] == "medium" and found[0]["type"] == "Brute force"


def test_failures_on_four_accounts_are_not_password_spraying():
    # One IP, four different accounts, one failure each: below the 5 account threshold.
    few = [f"2026-01-01T09:00:{s:02d} login fail user=u{s} ip=203.0.113.9" for s in range(4)]
    assert log_detect.detect_auth(log_detect.parse_auth(few)) == []


def test_spraying_spread_beyond_window_is_not_flagged():
    # Five accounts, but each failure is three minutes after the last: no 5 minute window holds five.
    slow = [f"2026-01-01T09:{m:02d}:00 login fail user=u{m} ip=203.0.113.9" for m in (0, 3, 6, 9, 12)]
    assert log_detect.detect_auth(log_detect.parse_auth(slow)) == []


def test_web_rules_catch_each_attack_and_skip_normal_traffic():
    found = log_detect.detect_web(lines("access.log"))
    types = sorted(f["type"] for f in found)
    assert types == ["Cross-site scripting", "Path traversal", "SQL injection", "SQL injection"]
    assert not any("10.0.4." in f["detail"] for f in found)


def test_blocked_request_is_low_severity():
    found = log_detect.detect_web(lines("access.log"))
    assert [f["severity"] for f in found if f["type"] == "Path traversal"] == ["low"]


def test_access_review_findings():
    read = lambda n: access_review.read(os.path.join(S, n))
    found = access_review.review(read("accounts.csv"), read("hr_roster.csv"), read("role_policy.csv"),
                                 today=date(2026, 10, 13))
    by_user = {}
    for user, sev, msg, _ in found:
        by_user.setdefault(user, []).append(msg)
    assert any("domain-admins" in m for m in by_user["alee"])
    assert any("terminated" in m for m in by_user["olduser"])
    assert any("leave" in m for m in by_user["cdiaz"])
    assert "svc_backup" not in by_user and "jsmith" not in by_user


def test_access_review_orphaned_and_stale_accounts():
    accounts = [
        {"username": "ghost", "role": "analyst", "groups": "reporting", "last_login": "2026-10-12"},
        {"username": "dormant", "role": "analyst", "groups": "reporting", "last_login": "2026-07-01"},
        {"username": "edge", "role": "analyst", "groups": "reporting", "last_login": "2026-07-15"},
        {"username": "edge91", "role": "analyst", "groups": "reporting", "last_login": "2026-07-14"},
    ]
    roster = [{"username": "dormant", "status": "active", "role": "analyst"},
              {"username": "edge", "status": "active", "role": "analyst"},
              {"username": "edge91", "status": "active", "role": "analyst"}]
    policy = [{"role": "analyst", "allowed_groups": "reporting"}]
    found = access_review.review(accounts, roster, policy, today=date(2026, 10, 13))
    by_user = {user: (sev, msg) for user, sev, msg, _ in found}
    assert by_user["ghost"][0] == "high" and "orphaned" in by_user["ghost"][1]
    assert by_user["dormant"][0] == "low" and "104 days" in by_user["dormant"][1]
    # exactly 90 days since last login is not stale yet
    assert "edge" not in by_user
    # 91 days is the first day flagged
    assert by_user["edge91"][0] == "low" and "91 days" in by_user["edge91"][1]


def test_access_review_clean_accounts_produce_no_findings():
    accounts = [{"username": "ok", "role": "engineer", "groups": "deploy;reporting", "last_login": "2026-10-12"}]
    roster = [{"username": "ok", "status": "active", "role": "engineer"}]
    policy = [{"role": "engineer", "allowed_groups": "deploy;reporting"}]
    assert access_review.review(accounts, roster, policy, today=date(2026, 10, 13)) == []


def test_url_encoded_sql_injection_is_decoded_and_detected():
    line = '203.0.113.5 - - [01/Jan/2026:09:00:00] "GET /items?id=1%27%20OR%201=1 HTTP/1.1" 200'
    found = log_detect.detect_web([line])
    assert len(found) == 1 and found[0]["type"] == "SQL injection" and found[0]["severity"] == "high"
    # the detail shows the decoded URL, not the %27 form
    assert "1' OR 1=1" in found[0]["detail"]


def test_report_lists_most_severe_first_and_counts_each_level():
    findings = [
        {"type": "Path traversal", "technique": "T1083", "severity": "low", "detail": "a"},
        {"type": "Brute force", "technique": "T1110.001", "severity": "high", "detail": "b"},
        {"type": "Brute force", "technique": "T1110.001", "severity": "medium", "detail": "c"},
    ]
    out = log_detect.report(findings).splitlines()
    assert [l.split(" | ")[0] for l in out[2:5]] == ["| high", "| medium", "| low"]
    assert out[-1] == "Total: 3 findings (1 high, 1 medium, 1 low)"


def test_parse_auth_skips_lines_that_do_not_match():
    parsed = log_detect.parse_auth([
        "2026-10-12T09:00:00 login fail user=bob ip=10.0.0.5\n",
        "not a log line\n",
        "\n",
        "2026-10-12T09:01:00 login success user=bob ip=10.0.0.5\n",
    ])
    assert [(e["result"], e["user"]) for e in parsed] == [("fail", "bob"), ("success", "bob")]


def test_role_missing_from_policy_makes_every_group_extra():
    accounts = [{"username": "pat", "role": "contractor", "groups": "reporting;deploy", "last_login": "2026-10-12"}]
    roster = [{"username": "pat", "status": "active", "role": "contractor"}]
    found = access_review.review(accounts, roster, policy=[], today=date(2026, 10, 13))
    assert len(found) == 1
    user, severity, msg, action = found[0]
    assert (user, severity, action) == ("pat", "high", "Remove extra groups")
    assert "deploy, reporting" in msg


def test_success_before_the_burst_does_not_raise_severity():
    # A login that succeeded before the failures started is not evidence of a guessed password.
    log = ["2026-01-01T10:00:00 login success user=amy ip=203.0.113.9"]
    log += [f"2026-01-01T10:0{i}:00 login fail user=amy ip=203.0.113.9" for i in range(1, 6)]
    found = log_detect.detect_auth(log_detect.parse_auth(log))
    assert len(found) == 1 and found[0]["severity"] == "medium" and found[0]["type"] == "Brute force"


def test_access_review_main_saves_findings_csv(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    access_review.main([os.path.join(S, n) for n in ("accounts.csv", "hr_roster.csv", "role_policy.csv")])
    saved = (tmp_path / "access_review_findings.csv").read_text().splitlines()
    assert saved[0] == "username,severity,finding,recommended_action"
    assert len(saved) > 1
    assert "Saved to access_review_findings.csv" in capsys.readouterr().out


def test_log_detect_main_picks_the_detector_for_each_log_type(capsys):
    log_detect.main([os.path.join(S, "auth.log"), os.path.join(S, "access.log")])
    out = capsys.readouterr().out
    assert "Brute force followed by successful login" in out
    assert "Password spraying" in out
    assert "SQL injection" in out
    assert "Total:" in out
