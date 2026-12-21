"""IMAP modified UTF-7 (RFC 3501) for mailbox names, and the quoting that wraps them."""

import pytest

from icloud_remote_mcp import server


@pytest.mark.parametrize("name", ["INBOX", "Sent Messages", "Éléments", "Travail/Privé", "Dossier & co"])
def test_utf7_roundtrip(name):
    assert server._utf7_decode(server._utf7_encode(name)) == name


def test_ascii_is_unchanged():
    assert server._utf7_encode("INBOX") == "INBOX"


def test_ampersand_is_escaped():
    # '&' is the shift character in modified UTF-7 and must be encoded as '&-'
    assert server._utf7_encode("A&B") == "A&-B"


def test_control_chars_do_not_survive_quoting():
    # A CR/LF in a mailbox name must not reach the IMAP stream verbatim.
    quoted = server._q("box\r\nEVIL")
    assert "\r" not in quoted and "\n" not in quoted
