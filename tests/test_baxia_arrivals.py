"""Where an accepted Baxia slide lands when the target is an application page.

Alibaba's search redirects ``/trade/search?SearchText=...`` to ``/search/page``,
either before showing the slider or when the accepted slide reloads. Only the
issued URL used to count, so wafer logged "result remained pending" and threw
the results away (2026-12-07, live on Patchright 1.59.1 and 1.64.4).
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from wafer.browser._drag import _baxia_arrivals, _page_reached_baxia_target

ISSUED = "https://www.alibaba.com/trade/search?SearchText=phone+case"
ISSUED_EXTENDED = ISSUED + "&has4Tab=true&tab=all"
LANDED = "https://www.alibaba.com/search/page?SearchText=phone+case&from=tradeSearch"
RESULTS = "<html><body>search results</body></html>"
PUNISH = '<html><script>location="/_____tmd_____/punish?x5secdata=x"</script></html>'


def _response(url, status=200, via=()):
    """A document response whose request was redirected through *via*."""
    request = None
    for hop in (*via, url):
        request = SimpleNamespace(url=hop, redirected_from=request)
    return SimpleNamespace(url=url, status=status, request=request)


def _reached(page_url, arrivals, html=RESULTS, handle=None):
    page = MagicMock()
    page.url = page_url
    page.content.return_value = html
    with patch("wafer.browser._drag._find_baxia_frame", return_value=handle):
        return _page_reached_baxia_target(page, ISSUED, None, arrivals)


class TestSliderShownAfterARedirect:
    def test_its_own_address_reloaded_counts(self):
        arrivals = _baxia_arrivals(ISSUED, LANDED, [])
        assert _reached(LANDED, arrivals)

    def test_still_needs_the_challenge_gone(self):
        arrivals = _baxia_arrivals(ISSUED, LANDED, [])
        assert not _reached(LANDED, arrivals, html=PUNISH)
        assert not _reached(LANDED, arrivals, handle=object())

    def test_without_the_arrivals_it_is_not_the_target(self):
        assert not _reached(LANDED, None)


class TestRedirectAfterTheAccept:
    def test_where_the_reload_of_the_issued_url_lands(self):
        documents = [_response(LANDED, via=(ISSUED, ISSUED_EXTENDED))]
        arrivals = _baxia_arrivals(ISSUED, ISSUED, documents)
        assert _reached(LANDED, arrivals)

    def test_a_redirect_still_in_flight_is_not_an_arrival(self):
        documents = [_response(ISSUED_EXTENDED, status=302, via=(ISSUED,))]
        assert LANDED not in _baxia_arrivals(ISSUED, ISSUED, documents)

    def test_a_navigation_that_started_elsewhere(self):
        documents = [_response(LANDED, via=("https://www.alibaba.com/",))]
        assert not _reached(LANDED, _baxia_arrivals(ISSUED, ISSUED, documents))

    def test_another_host_or_a_punishment_page(self):
        for url in (
            "https://login.alibaba.com/signin",
            "https://example.com/search/page",
            "https://www.alibaba.com/trade/search/_____tmd_____/punish?x=1",
        ):
            documents = [_response(url, via=(ISSUED,))]
            assert url not in _baxia_arrivals(ISSUED, ISSUED, documents)

    def test_an_error_page(self):
        documents = [_response(LANDED, status=503, via=(ISSUED,))]
        assert LANDED not in _baxia_arrivals(ISSUED, ISSUED, documents)


def test_a_punishment_callback_target_takes_no_arrivals():
    issued = (
        "https://www.alibaba.com/trade/search/_____tmd_____/punish?x5secdata=a"
        "&x5step=1"
    )
    assert _baxia_arrivals(issued, LANDED, [_response(LANDED)]) == set()
