"""Input validation that stops injection through tool arguments."""

import pytest

from icloud_remote_mcp import server
from icloud_remote_mcp.server import UserError


class TestMailUid:
    def test_accepts_digits_and_strips(self):
        assert server._mail_uid(" 17383 ") == "17383"

    @pytest.mark.parametrize("bad", ["1\r\nA LOGOUT", "1 BODY[]", "abc", "", "1.2", "-1"])
    def test_rejects_non_numeric(self, bad):
        with pytest.raises(UserError):
            server._mail_uid(bad)


class TestCalUid:
    def test_accepts_normal_uid(self):
        uid = "A6A97894-D19A-415E-939E-3FAB137637CD"
        assert server._cal_uid(uid) == uid

    @pytest.mark.parametrize("bad", ["../../x", "a\r\nb", "a/b", "a\\b", "x\x00y", "", "u" * 256])
    def test_rejects_dangerous(self, bad):
        with pytest.raises(UserError):
            server._cal_uid(bad)


class TestAsciiSafe:
    def test_accepts_plain(self):
        assert server._ascii_safe("hello") == '"hello"'

    @pytest.mark.parametrize("bad", ['a"b', "a\\b", "a\r\nb", "café"])
    def test_rejects_quotes_and_non_ascii(self, bad):
        with pytest.raises(UserError):
            server._ascii_safe(bad)


class TestParseDt:
    def test_date_only(self):
        d = server._parse_dt("2026-12-18", all_day=True)
        assert (d.year, d.month, d.day) == (2026, 12, 18)

    def test_datetime_gets_timezone(self):
        d = server._parse_dt("2026-12-18T08:00")
        assert d.tzinfo is not None

    def test_invalid_raises(self):
        with pytest.raises(UserError):
            server._parse_dt("not-a-date")
