"""PerimeterX's captcha served as an ordinary 200 (www.samsclub.com).

A product page answered with a 307 to ``/are-you-human?url=...&uuid=...``, and
that URL returns PerimeterX's captcha document as HTTP 200. wafer followed the
redirect and classified nothing: PerimeterX's body markers were only read on
403/429, so a caller got a 16 KB interstitial as a successful read, and a
retry or browser solve would have been aimed at the captcha URL, which shows
the captcha to everyone, instead of the product page, which a stock Chrome is
served directly (measured 2026-12-06).
"""

import pathlib
from unittest.mock import patch

import pytest

from tests.conftest import MockResponse, make_async_session, make_sync_session
from wafer._challenge import ChallengeType, detect_challenge, is_px_captcha_page
from wafer._errors import ChallengeDetected

_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_CAPTCHA = (_FIXTURES / "samsclub_px_are_you_human_2026-12-06.html").read_text(
    encoding="utf-8"
)
_PRODUCT = "https://www.samsclub.com/ip/honey-nut-cheerios-cereal-2boxes-27-5oz/13605456608"
_CAPTCHA_URL = (
    "https://www.samsclub.com/are-you-human?url=L2lw&uuid=23173ba5-f1c5-11f1-"
    "85ce-7c218eac006b&vid=&g=b"
)
_REAL_PAGE = "<html><body>" + "Honey Nut Cheerios " * 200 + "</body></html>"


class TestIsPxCaptchaPage:
    def test_the_real_captured_page(self):
        assert is_px_captcha_page(_CAPTCHA)

    def test_detected_at_status_200(self):
        assert (
            detect_challenge(200, {}, _CAPTCHA, _CAPTCHA_URL)
            is ChallengeType.PERIMETERX
        )

    def test_detected_without_a_url(self):
        assert detect_challenge(200, {}, _CAPTCHA) is ChallengeType.PERIMETERX

    def test_quoted_markup_is_not_a_challenge(self):
        """A page that shows the markup as text (docs, a bug report)."""

        body = (
            "<p>Add &lt;div id=&quot;px-captcha&quot;&gt; and set "
            "window._pxAppId = 'PXabc123' on your page.</p>"
        )
        assert not is_px_captcha_page(body)
        assert detect_challenge(200, {}, body) is None

    def test_the_element_alone_is_not_enough(self):
        assert not is_px_captcha_page('<div id="px-captcha"></div>')

    def test_the_app_id_alone_is_not_enough(self):
        """Sites load PerimeterX's sensor on ordinary pages."""

        body = "<script>window._pxAppId = 'PXsLC3j22K';</script><p>hello</p>"
        assert not is_px_captcha_page(body)
        assert detect_challenge(200, {}, body) is None

    def test_a_normal_page_is_untouched(self):
        assert detect_challenge(200, {}, _REAL_PAGE) is None


def _redirect_then_captcha():
    return [
        MockResponse(307, {"location": _CAPTCHA_URL}, ""),
        MockResponse(200, {}, _CAPTCHA),
    ]


class TestRetryTargetsTheOriginalUrl:
    def test_sync_rotation_goes_back_to_the_product_page(self):
        session, mock = make_sync_session(
            _redirect_then_captcha(), max_rotations=1, max_retries=0
        )
        with pytest.raises(ChallengeDetected) as excinfo:
            session.get(_PRODUCT)
        assert excinfo.value.challenge_type == "perimeterx"
        requested = [entry[1] for entry in mock.request_log]
        assert requested[:3] == [_PRODUCT, _CAPTCHA_URL, _PRODUCT]

    def test_sync_response_names_the_callers_url_not_the_captcha(self):
        """Without rotations the challenge is returned, flagged, not raised."""

        session, _ = make_sync_session(
            _redirect_then_captcha(), max_rotations=0, max_retries=0
        )
        resp = session.get(_PRODUCT)
        assert resp.challenge_type == "perimeterx"
        assert resp.url == _PRODUCT

    def test_a_redirect_that_is_not_a_captcha_is_not_rewound(self):
        """Only the captcha document triggers the rewind."""

        session, mock = make_sync_session(
            [
                MockResponse(302, {"location": "https://www.samsclub.com/p2"}, ""),
                MockResponse(200, {}, _REAL_PAGE),
            ]
        )
        resp = session.get(_PRODUCT)
        assert resp.url == "https://www.samsclub.com/p2"
        assert [entry[1] for entry in mock.request_log] == [
            _PRODUCT,
            "https://www.samsclub.com/p2",
        ]

    @pytest.mark.asyncio
    async def test_async_rotation_goes_back_to_the_product_page(self):
        session, mock = make_async_session(
            _redirect_then_captcha(), max_rotations=1, max_retries=0
        )
        with pytest.raises(ChallengeDetected) as excinfo:
            await session.get(_PRODUCT)
        assert excinfo.value.challenge_type == "perimeterx"
        requested = [entry[1] for entry in mock.request_log]
        assert requested[:3] == [_PRODUCT, _CAPTCHA_URL, _PRODUCT]


class TestOnlyARealInterstitial:
    def test_the_sensor_and_a_hidden_mount_are_an_ordinary_page(self):
        page = (
            "<html><script>window._pxAppId = 'PXabc12345';</script>"
            '<div id="px-captcha" style="display:none"></div>'
            + "<p>product</p>" * 200
            + "</html>"
        )
        assert not is_px_captcha_page(page)

    def test_a_large_page_is_not_an_interstitial(self):
        assert not is_px_captcha_page(_CAPTCHA + "<p>listing</p>" * 8000)


class TestAPostIsNotSentAgain:
    """A POST answered with a redirect may already have been processed."""

    def test_sync(self):
        session, mock = make_sync_session(
            [
                MockResponse(303, {"location": _CAPTCHA_URL}, ""),
                *[MockResponse(200, {}, _CAPTCHA) for _ in range(6)],
            ],
            max_rotations=2,
            max_retries=0,
        )
        with patch("time.sleep"), pytest.raises(ChallengeDetected):
            session.post(_PRODUCT, json={"order": 1})
        assert [url for _, url, *_ in mock.request_log].count(_PRODUCT) == 1

    async def test_async(self):
        session, mock = make_async_session(
            [
                MockResponse(303, {"location": _CAPTCHA_URL}, ""),
                *[MockResponse(200, {}, _CAPTCHA) for _ in range(6)],
            ],
            max_rotations=2,
            max_retries=0,
        )
        with patch("asyncio.sleep"), pytest.raises(ChallengeDetected):
            await session.post(_PRODUCT, json={"order": 1})
        assert [url for _, url, *_ in mock.request_log].count(_PRODUCT) == 1


class TestBlockRedirect:
    """The 3xx into the block page, seen by a follow_redirects=False caller.

    www.walmart.ca, 2026-12-09: a category page answered 307 with this Location
    (uuid zeroed here), body "blocked - redirecting", and wafer returned it as a
    plain 307, so a session with a browser_solver never solved it.
    """

    _WALMART = (
        "/blocked?url=L2VuL2Jyb3dzZS9ncm9jZXJ5L3BhbnRyeS1mb29kL2NlcmVhbC1icmVha2Zh"
        "c3QvMTAwMTlfNjAwMDE5NDMyNjM0Nl82MDAwMTk0MzI4NTA2P3BhZ2U9Mg==&uuid="
        "00000000-0000-0000-0000-000000000000&vid=&g=b"
    )

    @pytest.mark.parametrize(
        "location",
        [
            _WALMART,
            "https://www.walmart.ca" + _WALMART,
            "/are-you-human?url=L2lwL3Rlc3QvMTIz&uuid=0000&vid=&g=b",
        ],
    )
    def test_the_block_hop_is_perimeterx(self, location):
        headers = {"location": location, "content-type": "text/plain"}
        verdict = detect_challenge(307, headers, "blocked - redirecting")
        assert verdict == ChallengeType.PERIMETERX

    @pytest.mark.parametrize(
        "location",
        [
            "/blocked",  # an ordinary page of that name
            "/blocked?url=not-a-path&uuid=1&g=b",
            "/account/blocked?url=L2lwL3Rlc3Q=&uuid=1&g=b",
        ],
    )
    def test_other_redirects_are_not(self, location):
        headers = {"location": location}
        assert detect_challenge(302, headers, "") is None

    def test_a_text_plain_hop_is_flagged_through_a_session(self):
        # The loop judged a body only for page content types, so the
        # text/plain hop came back as a plain 307.
        location = self._WALMART
        session, client = make_sync_session(
            [
                MockResponse(
                    307,
                    {"location": location, "content-type": "text/plain"},
                    "blocked - redirecting",
                )
            ],
            follow_redirects=False,
            max_rotations=0,
        )
        response = session.get("https://www.walmart.ca/en/browse/grocery?page=2")
        assert response.challenge_type == "perimeterx"
