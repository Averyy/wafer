"""A caller's sec-ch-ua in session headers is replaced, never doubled."""

from wreq import Emulation

from wafer import SyncSession


def _hints(headers: dict) -> list[str]:
    return [k for k in headers if k.lower() == "sec-ch-ua"]


def test_any_capitalisation_gives_one_header():
    for name in ("sec-ch-ua", "Sec-CH-UA", "Sec-Ch-Ua"):
        sent = SyncSession(headers={name: "mine"})._compute_client_headers()
        assert len(_hints(sent)) == 1
        assert sent[_hints(sent)[0]] != "mine"


def test_the_callers_other_headers_are_kept():
    sent = SyncSession(
        headers={"Sec-CH-UA": "mine", "X-Custom": "1", "Accept": "text/html"}
    )._compute_client_headers()
    assert sent["X-Custom"] == "1" and sent["Accept"] == "text/html"


def test_a_family_without_hints_leaves_the_callers_alone():
    sent = SyncSession(
        emulation=Emulation.Firefox152, headers={"Sec-CH-UA": "mine"}
    )._compute_client_headers()
    assert sent["Sec-CH-UA"] == "mine"
