"""Amazon's error page answering a visitor with no session.

amazon.ca served it (503) to a cold search from wafer and from an unautomated
Chrome alike, and served the search once the homepage had been visited
(2026-12-07).
"""

from unittest.mock import patch

import pytest

from tests.conftest import (
    MockResponse,
    make_async_session,
    make_sync_session,
)
from wafer._challenge import ChallengeType
from wafer._solvers import amazon_session_url

SEARCH = "https://www.amazon.ca/s?k=usb+c+cable"
HOME = "https://www.amazon.ca/"

# The shape of the 1.9 KB page, with its artwork.
ERROR_PAGE = (
    "<!doctype html><html><head><title>Amazon.ca Something Went Wrong</title>"
    '</head><body><a href="/"><img src="https://images-na.ssl-images-amazon.com'
    '/images/G/15/error/500-title._TTD_.png" alt="Sorry!"></a></body></html>'
)


def _refusal():
    return MockResponse(503, {"content-type": "text/html"}, ERROR_PAGE)


def _home():
    return MockResponse(
        200,
        {"content-type": "text/html", "set-cookie": "session-id=1; Path=/"},
        "<html><body>home</body></html>",
    )


def _waf_home():
    return MockResponse(
        202,
        {"content-type": "text/html", "x-amzn-waf-action": "challenge"},
        "<html><body></body></html>",
    )


def _results():
    return MockResponse(
        200, {"content-type": "text/html"}, "<html><body>results</body></html>"
    )


def _urls(client):
    return [str(url) for _method, url, _kwargs in client.request_log]


class TestAmazonSessionUrl:
    def test_names_the_marketplace_homepage(self):
        assert amazon_session_url(503, SEARCH, ERROR_PAGE) == HOME

    @pytest.mark.parametrize(
        "status,url,body",
        [
            (500, SEARCH, ERROR_PAGE),
            (503, "https://example.com/s?k=x", ERROR_PAGE),
            (503, "https://amazon.ca.example.com/s?k=x", ERROR_PAGE),
            (503, HOME, ERROR_PAGE),
            (503, SEARCH, "<html>Service Unavailable</html>"),
            (503, SEARCH, None),
        ],
    )
    def test_anything_else_is_left_alone(self, status, url, body):
        assert amazon_session_url(status, url, body) is None


class TestWarmUp:
    def test_visits_the_homepage_and_replays_without_spending_a_retry(self):
        session, client = make_sync_session(
            [_refusal(), _home(), _results()], max_retries=0
        )
        response = session.get(SEARCH)
        assert response.status_code == 200
        assert response.was_retried
        assert _urls(client) == [SEARCH, HOME, SEARCH]
        # The replay navigates on from the homepage.
        assert client.request_log[-1][2]["headers"]["Referer"] == HOME

    def test_the_replay_after_a_redirect_still_comes_from_the_homepage(self):
        # A redirect before the error page used to leave its hop Referer in
        # force, so the replay no longer said it came from the homepage.
        hop = MockResponse(301, {"location": SEARCH}, "")
        session, client = make_sync_session(
            [hop, _refusal(), _home(), _results()], max_retries=0
        )
        response = session.get("https://www.amazon.ca/s?k=usb")
        assert response.status_code == 200
        assert client.request_log[-1][2]["headers"]["Referer"] == HOME

    @pytest.mark.parametrize("make", [make_sync_session, make_async_session])
    async def test_a_safari_replay_is_a_navigation_not_a_redirect_hop(self, make):
        # The Safari identity orders a redirect hop apart from a navigation
        # (WebKit 26.6.2, 2026-12-11); the replay is a navigation on from the
        # homepage, not a hop of the chain before the error page.
        hop = MockResponse(301, {"location": SEARCH}, "")
        session, client = make([hop, _refusal(), _home(), _results()], max_retries=0)
        session._switch_to_safari()
        session._client_headers = session._compute_client_headers()
        response = session.get("https://www.amazon.ca/s?k=usb")
        if make is make_async_session:
            response = await response
        assert response.status_code == 200
        replay = client.request_log[-1][2]
        assert replay["orig_headers"][:5] == [
            "Host", "Sec-Fetch-Dest", "User-Agent", "Accept", "Referer",
        ]

    def test_homepage_behind_aws_waf_goes_to_the_browser(self):
        session, client = make_sync_session(
            [_refusal(), _waf_home(), _results()],
            max_retries=0,
            browser_solver=object(),
        )
        with patch.object(session, "_try_browser_solve", return_value=True) as solve:
            response = session.get(SEARCH)
        assert response.status_code == 200
        assert solve.call_args.args[:2] == (ChallengeType.AWSWAF, HOME)
        assert solve.call_args.kwargs == {"use_solve_origin": False}
        assert _urls(client) == [SEARCH, HOME, SEARCH]

    def test_homepage_that_asks_to_continue_shopping_is_answered(self):
        captcha = MockResponse(
            200,
            {"content-type": "text/html"},
            "<html><body>amazon <a href='/?continue=1'>Continue shopping</a>"
            "</body></html>",
        )
        session, client = make_sync_session(
            [_refusal(), captcha, _home(), _results()], max_retries=0
        )
        assert session.get(SEARCH).status_code == 200
        assert _urls(client) == [SEARCH, HOME, HOME + "?continue=1", SEARCH]

    def test_without_a_solver_the_error_page_is_still_the_answer(self):
        session, client = make_sync_session(
            [_refusal(), _waf_home(), _refusal()], max_retries=1
        )
        with patch("wafer._sync.time.sleep"):
            response = session.get(SEARCH)
        assert response.status_code == 503
        # One visit to the homepage, then the ordinary server-error retry.
        assert _urls(client) == [SEARCH, HOME, SEARCH]

    def test_only_a_get_is_warmed(self):
        session, client = make_sync_session([_refusal()], max_retries=0)
        assert session.post(SEARCH).status_code == 503
        assert _urls(client) == [SEARCH]

    def test_an_embedded_request_is_left_alone(self):
        session, client = make_sync_session(
            [_refusal()], max_retries=0, embed_origin="https://www.amazon.ca"
        )
        assert session.get(SEARCH).status_code == 503
        assert _urls(client) == [SEARCH]

    @pytest.mark.asyncio
    async def test_async_visits_the_homepage_and_replays(self):
        session, client = make_async_session(
            [_refusal(), _home(), _results()], max_retries=0
        )
        response = await session.get(SEARCH)
        assert response.status_code == 200
        assert _urls(client) == [SEARCH, HOME, SEARCH]

    @pytest.mark.asyncio
    async def test_async_homepage_behind_aws_waf_goes_to_the_browser(self):
        session, client = make_async_session(
            [_refusal(), _waf_home(), _results()],
            max_retries=0,
            browser_solver=object(),
        )
        with patch.object(session, "_try_browser_solve", return_value=True) as solve:
            response = await session.get(SEARCH)
        assert response.status_code == 200
        assert solve.await_args.args[:2] == (ChallengeType.AWSWAF, HOME)
