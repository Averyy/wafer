"""Tests for fingerprint management and sec-ch-ua generation."""

import os
import re
from unittest.mock import patch

import pytest
from wreq import Emulation

from wafer._fingerprint import (
    _CHROME_BUILDS,
    _EDGE_BUILDS,
    CHROME_PROFILES,
    FingerprintManager,
    build_fingerprint_envelope,
    chrome_full_version,
    chrome_navigation_accept,
    chrome_version,
    chrome_version_from_ua,
    emulation_family,
    emulation_is_mobile,
    emulation_major_version,
    emulation_user_agent,
    family_headers,
    full_version,
    generate_sec_ch_ua,
    sec_ch_ua,
    wreq_emulation,
)


class TestWireIdenticalReleases:
    def test_presented_and_profile_versions(self):
        from wafer._fingerprint import (
            emulation_for_version,
            presented_chrome_version,
            wire_identical_chrome,
        )

        assert presented_chrome_version(Emulation.Chrome154) == 159
        assert presented_chrome_version(Emulation.Chrome153) == 153
        for release in (154, 155, 156, 157, 158, 159):
            assert emulation_for_version(release) == Emulation.Chrome154
            assert wire_identical_chrome(release, Emulation.Chrome154)
        assert emulation_for_version(160) is None
        assert not wire_identical_chrome(153, Emulation.Chrome154)

    def test_brands_match_the_real_browsers(self):
        # Captured 2026-11-03: Google Chrome 156 (macOS), 157 (Linux).
        assert generate_sec_ch_ua(156) == (
            '"Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156"'
        )
        assert generate_sec_ch_ua(157) == (
            '"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"'
        )
        # Captured 2026-11-24: Google Chrome 158.0.8127.38 (macOS).
        assert generate_sec_ch_ua(158) == (
            '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"'
        )
        # Captured 2026-12-09: Google Chrome 159.0.8154.59 (macOS).
        assert generate_sec_ch_ua(159) == (
            '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"'
        )


class TestSecChUaGeneration:
    """Verify sec-ch-ua output matches real Chrome for known versions.

    Expected values computed from the Chromium source algorithm and
    validated against observed Chrome headers in the wild.
    """

    def test_chrome_131(self):
        result = generate_sec_ch_ua(131)
        assert result == (
            '"Google Chrome";v="131", '
            '"Chromium";v="131", '
            '"Not_A Brand";v="24"'
        )

    def test_chrome_134(self):
        result = generate_sec_ch_ua(134)
        assert result == (
            '"Chromium";v="134", '
            '"Not:A-Brand";v="24", '
            '"Google Chrome";v="134"'
        )

    def test_chrome_138(self):
        result = generate_sec_ch_ua(138)
        assert result == (
            '"Not)A;Brand";v="8", '
            '"Chromium";v="138", '
            '"Google Chrome";v="138"'
        )

    def test_chrome_145(self):
        result = generate_sec_ch_ua(145)
        assert result == (
            '"Not:A-Brand";v="99", '
            '"Google Chrome";v="145", '
            '"Chromium";v="145"'
        )

    def test_chrome_130(self):
        result = generate_sec_ch_ua(130)
        assert result == (
            '"Chromium";v="130", '
            '"Google Chrome";v="130", '
            '"Not?A_Brand";v="99"'
        )

    def test_chrome_143(self):
        result = generate_sec_ch_ua(143)
        assert result == (
            '"Google Chrome";v="143", '
            '"Chromium";v="143", '
            '"Not A(Brand";v="24"'
        )

    def test_chrome_153(self):
        # Captured from Google Chrome 153.0.8010.53 on 2026-09-24.
        result = generate_sec_ch_ua(153)
        assert result == (
            '"Google Chrome";v="153", '
            '"Not_A Brand";v="8", '
            '"Chromium";v="153"'
        )

    def test_chrome_154(self):
        # Captured from Google Chrome 154.0.8037.93 on 2026-10-05.
        result = generate_sec_ch_ua(154)
        assert result == (
            '"Chromium";v="154", '
            '"Google Chrome";v="154", '
            '"Not A(Brand";v="99"'
        )

    def test_grease_chars_cycle_every_11(self):
        """Chrome versions 11 apart should produce the same GREASE chars."""
        v100 = generate_sec_ch_ua(100)
        v111 = generate_sec_ch_ua(111)
        # Extract GREASE brand from each -- both should have same
        # char pattern since 100 % 11 == 111 % 11 == 1
        assert "Not(A:Brand" in v100
        assert "Not(A:Brand" in v111

    def test_full_cycle_repeats_at_66(self):
        """The sec-ch-ua pattern repeats every lcm(11, 3, 6) = 66 versions."""
        assert generate_sec_ch_ua(100) == generate_sec_ch_ua(166).replace(
            "166", "100"
        )


class TestPlatformVersion:
    """Sec-CH-UA-Platform-Version as Chrome computes it on each platform
    (GetPlatformVersion, components/embedder_support/user_agent_utils.cc)."""

    @staticmethod
    def _detect(monkeypatch, system, **platform_attrs):
        import platform as platform_module

        from wafer import _fingerprint

        monkeypatch.setattr(platform_module, "system", lambda: system)
        for name, value in platform_attrs.items():
            monkeypatch.setattr(platform_module, name, value)
        return _fingerprint._detect_platform_version()

    @staticmethod
    def _registry(monkeypatch, value=None, error=None):
        import sys
        import types

        def query(_key, name):
            assert name == "Windows.Foundation.UniversalApiContract"
            if error is not None:
                raise error
            return value, 4

        class Key:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        fake = types.SimpleNamespace(
            HKEY_LOCAL_MACHINE=object(),
            KEY_QUERY_VALUE=1,
            KEY_WOW64_64KEY=256,
            OpenKey=lambda *a: Key(),
            QueryValueEx=query,
        )
        monkeypatch.setitem(sys.modules, "winreg", fake)

    def test_macos_reports_its_marketing_version(self, monkeypatch):
        version = self._detect(
            monkeypatch, "Darwin", mac_ver=lambda: ("26.2", ("", "", ""), "")
        )
        assert version == '"26.2.0"'

    def test_linux_reports_none_whatever_the_kernel(self, monkeypatch):
        # wafer sent the kernel's (7.0.0 in a container), which no Linux
        # Chrome sends; stock Chrome 157 there reported "" (2026-11-04).
        version = self._detect(monkeypatch, "Linux", release=lambda: "7.0.0-linuxkit")
        assert version == '""'

    def test_windows_reports_the_api_contract_not_the_build(self, monkeypatch):
        self._registry(monkeypatch, value=(15 << 16) | 0)
        version = self._detect(monkeypatch, "Windows", version=lambda: "10.0.22631")
        assert version == '"15.0.0"'

    def test_windows_keeps_the_contracts_minor(self, monkeypatch):
        self._registry(monkeypatch, value=(19 << 16) | 1)
        version = self._detect(monkeypatch, "Windows", version=lambda: "10.0.26100")
        assert version == '"19.1.0"'

    def test_windows_without_the_registry_value_reports_the_highest_known(
        self, monkeypatch
    ):
        self._registry(monkeypatch, error=OSError("no value"))
        version = self._detect(monkeypatch, "Windows", version=lambda: "10.0.26200")
        assert version == '"19.0.0"'

    @pytest.mark.parametrize(
        ("build", "expected"),
        [("16299", '"5.0.0"'), ("17134", '"6.0.0"'), ("17692", '"6.0.0"')],
    )
    def test_windows_before_rs5_maps_its_build(self, monkeypatch, build, expected):
        # RS4 runs from 17134 to 17762 (base/win/windows_version.cc); a
        # read of the registry there would raise and report "19.0.0".
        self._registry(monkeypatch, error=AssertionError("not read"))
        version = self._detect(monkeypatch, "Windows", version=lambda: f"10.0.{build}")
        assert version == expected

    def test_windows_from_rs5_reads_the_registry(self, monkeypatch):
        self._registry(monkeypatch, value=7 << 16)
        version = self._detect(monkeypatch, "Windows", version=lambda: "10.0.17763")
        assert version == '"7.0.0"'

    def test_linux_empty_version_reaches_every_surface(self, monkeypatch):
        # The header and the envelope carry Chrome's quoted '""'; the CDP
        # metadata and userAgentData carry the bare empty string.
        from wafer import _fingerprint

        linux = self._detect(monkeypatch, "Linux", release=lambda: "7.0.0-linuxkit")
        monkeypatch.setattr(_fingerprint, "_HOST_PLATFORM_VERSION", linux)
        ua = (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"
        )
        metadata = _fingerprint.cdp_ua_metadata(ua)["userAgentMetadata"]
        assert metadata["platformVersion"] == ""
        headers = FingerprintManager(initial=Emulation.Chrome154).sec_ch_ua_headers()
        assert headers["sec-ch-ua-platform-version"] == '""'
        envelope = _fingerprint.build_fingerprint_envelope(Emulation.Chrome154)
        assert envelope["platform_version"] == '""'
        assert envelope["user_agent_data"]["platformVersion"] == ""


class TestChromeOSIdentity:
    UA = (
        "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
    )

    def test_page_requests_and_envelope_agree(self):
        from wafer import _fingerprint

        params = _fingerprint.cdp_ua_metadata(self.UA, "158.0.8127.138")
        page = params["userAgentMetadata"]
        manager = FingerprintManager(initial=Emulation.Chrome154)
        manager.pin_to_browser(self.UA, 158, "158.0.8127.138")
        headers = manager.sec_ch_ua_headers()
        envelope = _fingerprint.build_fingerprint_envelope(
            Emulation.Chrome154,
            self.UA,
            ch_major_version=158,
            ch_full_version="158.0.8127.138",
            ch_user_agent=self.UA,
        )

        assert params["platform"] == "Linux x86_64"
        assert page["platform"] == "Chrome OS"
        assert page["platformVersion"] == "16868.42.0"
        assert headers["sec-ch-ua-platform"] == '"Chrome OS"'
        assert headers["sec-ch-ua-platform-version"] == '"16868.42.0"'
        assert envelope["sec_ch_ua_platform"] == '"Chrome OS"'
        assert envelope["user_agent_data"]["platform"] == "Chrome OS"
        assert envelope["user_agent_data"]["platformVersion"] == "16868.42.0"

    def test_a_session_claims_it_whether_or_not_a_solve_pinned_it(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from threading import Thread
        from unittest.mock import patch

        from wafer import SyncSession
        from wafer.browser import BrowserSolver

        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(
                    (self.headers["User-Agent"], self.headers["sec-ch-ua-platform"])
                )
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        Thread(target=server.serve_forever, daemon=True).start()
        with patch("wafer.browser._solver.sys.platform", "linux"):
            solver = BrowserSolver(platform="chromeos")
        try:
            url = f"http://127.0.0.1:{server.server_port}/"
            with SyncSession(browser_solver=solver, max_retries=0) as session:
                session.get(url)
                session._retire_session("127.0.0.1")
                session.get(url)
                session._switch_to_chrome()
                session._rebuild_client()
                session.get(url)
        finally:
            solver.close()
            server.shutdown()
            server.server_close()

        assert len(seen) == 3
        assert all("(X11; CrOS x86_64 14541.0.0)" in agent for agent, _ in seen)
        assert {platform for _, platform in seen} == {'"Chrome OS"'}
        # Chrome OS has no Chrome 159 or 153, which the host's Chrome would say.
        assert [chrome_version_from_ua(agent) for agent, _ in seen] == [158, 158, 152]
        assert session.fingerprint_envelope()["user_agent"] == seen[-1][0]
        versions = session.fingerprint_envelope()["user_agent_data"]["fullVersionList"]
        assert {"brand": "Google Chrome", "version": "152.0.7977.132"} in versions


class TestChromeVersion:
    def test_known_profile(self):
        assert chrome_version(Emulation.Chrome145) == 145

    def test_oldest_profile(self):
        assert chrome_version(Emulation.Chrome100) == 100

    def test_non_chrome_returns_none(self):
        assert chrome_version(Emulation.Firefox133) is None

    def test_full_version_matches_transport_client_hints(self):
        assert chrome_full_version(Emulation.Chrome149) == "149.0.7827.201"

    def test_full_version_outside_the_table(self):
        # Above the table: the recent build rate (real 160 is 8195, seen
        # 2026-12-09); the 130-era 61 a major would give 8553. Below it:
        # unchanged.
        assert full_version(160) == "160.0.8178.58"
        assert full_version(120) == "120.0.6113.58"
        assert full_version(100) == "100.0.4893.58"

    def test_full_version_of_the_wire_verified_default(self):
        # Chrome154 presents 159, the newest release measured wire-identical
        # to it (2026-12-09), with the stable build all three desktop
        # platforms were served that day; the build the profile itself was
        # wire-verified against stays in the table.
        assert chrome_full_version(Emulation.Chrome154) == "159.0.8154.58"
        assert full_version(154) == "154.0.8037.93"
        assert chrome_full_version(Emulation.Chrome153) == "153.0.8010.53"

    def test_full_version_rejects_non_chrome(self):
        assert chrome_full_version(Emulation.Firefox133) is None


class TestChromeProfiles:
    def test_profiles_discovered(self):
        assert len(CHROME_PROFILES) == 46

    def test_newest_first(self):
        versions = [v for v, _ in CHROME_PROFILES]
        assert versions[0] == 154
        assert versions == sorted(versions, reverse=True)


class TestFingerprintManager:
    def test_defaults_to_newest_chrome(self):
        fm = FingerprintManager()
        assert fm.current == Emulation.Chrome154

    def test_custom_initial(self):
        fm = FingerprintManager(initial=Emulation.Chrome130)
        assert fm.current == Emulation.Chrome130

    def test_rotation_changes_profile(self):
        fm = FingerprintManager(initial=Emulation.Chrome154)
        original = fm.current
        fm.rotate()
        assert fm.current != original

    def test_rotation_cycles_through_profiles(self):
        fm = FingerprintManager(initial=Emulation.Chrome154)
        seen = {repr(fm.current)}
        for _ in range(45):  # 46 total profiles - 1 initial
            fm.rotate()
            seen.add(repr(fm.current))
        # Should have visited all 46 Chrome profiles
        assert len(seen) == 46

    def test_rotation_order_from_chrome_and_from_another_family(self):
        fm = FingerprintManager(initial=Emulation.Chrome154)
        assert [fm.rotate() for _ in range(3)] == [
            Emulation.Chrome153, Emulation.Chrome152, Emulation.Chrome151,
        ]
        # The ladder's Edge rung hands back to Chrome: newest first, and no
        # version skipped (an index into the list without the current one
        # went 154, then 152).
        fm = FingerprintManager(initial=Emulation.Edge148)
        assert [fm.rotate() for _ in range(3)] == [
            Emulation.Chrome154, Emulation.Chrome153, Emulation.Chrome152,
        ]

    def test_a_preflight_pin_does_not_lock_rotation(self):
        ua158 = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        )
        fm = FingerprintManager(initial=Emulation.Chrome154)
        fm.pin_to_browser(ua158, 158, "158.0.8127.38", preflight=True)
        assert fm.pinned and not fm.locks_rotation
        # Leaving it drops the browser's overrides with it.
        assert fm.rotate() == Emulation.Chrome153
        assert not fm.pinned
        assert fm.ua_override is None and fm.ch_version_override is None
        # A solve's pin binds cookies, and locks.
        fm.pin_to_browser(ua158, 158, "158.0.8127.38")
        assert fm.locks_rotation
        assert fm.rotate() == Emulation.Chrome154
        # A solve after a preflight replaces the preflight's pin.
        fm = FingerprintManager(initial=Emulation.Chrome154)
        fm.pin_to_browser(ua158, 158, "158.0.8127.38", preflight=True)
        fm.pin_to_browser(ua158, 158, "158.0.8127.38")
        assert fm.locks_rotation

    def test_pinning_prevents_rotation(self):
        fm = FingerprintManager(initial=Emulation.Chrome154)
        fm.pin()
        assert fm.pinned
        fm.rotate()
        assert fm.current == Emulation.Chrome154

    def test_pin_is_idempotent(self):
        fm = FingerprintManager()
        fm.pin()
        fm.pin()
        assert fm.pinned

    def test_reset_clears_pin(self):
        fm = FingerprintManager(initial=Emulation.Chrome130)
        fm.pin()
        fm.reset()
        assert not fm.pinned
        assert fm.current == Emulation.Chrome154  # resets to newest

    def test_reset_with_custom_emulation(self):
        fm = FingerprintManager()
        fm.reset(emulation=Emulation.Chrome130)
        assert fm.current == Emulation.Chrome130
        assert not fm.pinned

    def test_sec_ch_ua_headers_for_chrome(self):
        fm = FingerprintManager(initial=Emulation.Chrome154)
        headers = fm.sec_ch_ua_headers()
        assert "sec-ch-ua" in headers
        assert "sec-ch-ua-mobile" in headers
        assert "sec-ch-ua-platform" in headers
        assert '"159"' in headers["sec-ch-ua"]
        assert headers["sec-ch-ua-mobile"] == "?0"

    def test_sec_ch_ua_updates_after_rotation(self):
        fm = FingerprintManager(initial=Emulation.Chrome154)
        headers_before = fm.sec_ch_ua_headers()
        fm.rotate()
        headers_after = fm.sec_ch_ua_headers()
        # sec-ch-ua should change because the Chrome version changed
        assert headers_before["sec-ch-ua"] != headers_after["sec-ch-ua"]


class TestPinToBrowser:
    """After a browser solve, replay must match the solving browser's exact
    UA + client-hint version, even when it is newer than any wreq Emulation
    (Patchright's Chromium is often ahead of wreq). See pin_to_browser."""

    _UA_155 = (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
    )

    def test_newer_browser_pins_newest_emulation(self):
        # Browser Chrome155 has no wreq profile -> pin the newest (154) for TLS.
        fm = FingerprintManager(initial=Emulation.Chrome154)
        fm.pin_to_browser(self._UA_155, 155, "155.0.8059.26")
        assert fm.pinned
        assert fm.current == Emulation.Chrome154  # newest available TLS shape

    def test_exact_version_pins_that_emulation(self):
        # A browser version wreq DOES have pins that exact emulation.
        fm = FingerprintManager(initial=Emulation.Chrome154)
        ua147 = self._UA_155.replace("155.0.0.0", "147.0.0.0")
        fm.pin_to_browser(ua147, 147, "147.0.7727.24")
        assert fm.current == Emulation.Chrome147

    def test_ua_override_reflects_browser(self):
        fm = FingerprintManager(initial=Emulation.Chrome154)
        fm.pin_to_browser(self._UA_155, 155, "155.0.8059.26")
        assert fm.ua_override == self._UA_155

    def test_sec_ch_ua_uses_browser_version_not_emulation(self):
        # TLS emulation is Chrome154 but the hints must say 155 (cookie-bound).
        fm = FingerprintManager(initial=Emulation.Chrome154)
        fm.pin_to_browser(self._UA_155, 155, "155.0.8059.26")
        headers = fm.sec_ch_ua_headers()
        assert '"155"' in headers["sec-ch-ua"]
        assert '"154"' not in headers["sec-ch-ua"]

    def test_full_version_list_brands_share_real_build(self):
        # Real Chrome sends the same build for "Chromium" and "Google Chrome".
        fm = FingerprintManager(initial=Emulation.Chrome154)
        fm.pin_to_browser(self._UA_155, 155, "155.0.8059.26")
        fvl = fm.sec_ch_ua_headers()["sec-ch-ua-full-version-list"]
        builds = re.findall(r'"(?:Chromium|Google Chrome)";v="([^"]+)"', fvl)
        assert builds == ["155.0.8059.26", "155.0.8059.26"]

    def test_pin_to_browser_prevents_rotation(self):
        fm = FingerprintManager(initial=Emulation.Chrome154)
        fm.pin_to_browser(self._UA_155, 155, "155.0.8059.26")
        fm.rotate()
        assert fm.current == Emulation.Chrome154  # unchanged: pinned

    def test_reset_clears_all_overrides(self):
        fm = FingerprintManager(initial=Emulation.Chrome154)
        fm.pin_to_browser(self._UA_155, 155, "155.0.8059.26")
        fm.reset()
        assert fm.ua_override is None
        assert fm.ch_version_override is None
        assert fm.ch_full_version_override is None
        # sec-ch-ua falls back to the emulation version
        assert '"159"' in fm.sec_ch_ua_headers()["sec-ch-ua"]

    def test_missing_full_version_falls_back_to_major(self):
        # No real build available (e.g. UA-only) -> still sends coherent hints.
        fm = FingerprintManager(initial=Emulation.Chrome154)
        fm.pin_to_browser(self._UA_155, 155, None)
        headers = fm.sec_ch_ua_headers()
        assert '"155"' in headers["sec-ch-ua"]
        assert headers["sec-ch-ua-full-version-list"]  # non-empty

    def test_newer_browser_warns_about_version_skew(self, caplog):
        # A browser newer than any release measured wire-identical to a wreq
        # profile must not fail silently.
        fm = FingerprintManager(initial=Emulation.Chrome154)
        ua160 = self._UA_155.replace("155.0.0.0", "160.0.0.0")
        with caplog.at_level("WARNING", logger="wafer"):
            fm.pin_to_browser(ua160, 160, "160.0.8195.19")
        assert any(
            r.levelname == "WARNING" and "Chrome 160" in r.message
            for r in caplog.records
        )

    def test_a_wire_identical_browser_does_not_warn(self, caplog):
        # 155-159 send Chrome154's ClientHello and HTTP/2 exactly.
        fm = FingerprintManager(initial=Emulation.Chrome154)
        with caplog.at_level("WARNING", logger="wafer"):
            fm.pin_to_browser(self._UA_155, 155, "155.0.8059.86")
        assert not any(r.levelname == "WARNING" for r in caplog.records)
        assert fm.current == Emulation.Chrome154

    def test_exact_match_does_not_warn(self, caplog):
        # A browser wreq DOES have must not emit the skew warning.
        fm = FingerprintManager(initial=Emulation.Chrome154)
        ua154 = self._UA_155.replace("155.0.0.0", "154.0.0.0")
        with caplog.at_level("WARNING", logger="wafer"):
            fm.pin_to_browser(ua154, 154, "154.0.8037.93")
        assert not any(r.levelname == "WARNING" for r in caplog.records)


class TestSessionFingerprint:
    def test_session_has_fingerprint_manager(self):
        from wafer import SyncSession

        s = SyncSession()
        assert hasattr(s, "_fingerprint")
        assert s.emulation == Emulation.Chrome154

    @pytest.mark.live
    @pytest.mark.skipif(
        os.environ.get("WAFER_LIVE") != "1",
        reason="live network test; set WAFER_LIVE=1 to run",
    )
    def test_session_sends_sec_ch_ua(self):
        from wafer import SyncSession, chrome_full_version
        from wafer._base import DEFAULT_EMULATION

        s = SyncSession()
        resp = s.get("https://httpbin.org/headers")
        data = resp.json()
        headers = data["headers"]
        assert "Sec-Ch-Ua" in headers
        # The presented release, which can be newer than the TLS profile.
        major = chrome_full_version(DEFAULT_EMULATION).split(".")[0]
        assert f'"{major}"' in headers["Sec-Ch-Ua"]

    def test_session_rebuild_changes_emulation(self):
        from wafer import SyncSession

        s = SyncSession()
        assert s.emulation == Emulation.Chrome154
        s._fingerprint.rotate()
        s._rebuild_client()
        assert s.emulation != Emulation.Chrome154

    def test_the_accept_follows_the_presented_version(self):
        # Chrome 156+ names image/jxl in its navigation Accept, 154 does not
        # (measured 2026-11-03), so the Accept goes with the version on the
        # wire: the default's 159, a rotated profile's, a solving browser's.
        from wafer import SyncSession

        s = SyncSession()
        assert "image/jxl" in s._build_client_kwargs()["headers"]["Accept"]
        older = SyncSession(emulation=Emulation.Chrome153)
        assert "image/jxl" not in older._build_client_kwargs()["headers"]["Accept"]
        ua154 = (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
        )
        s._fingerprint.pin_to_browser(ua154, 154, "154.0.8037.92")
        assert "image/jxl" not in s._build_client_kwargs()["headers"]["Accept"]

    def test_a_callers_own_accept_is_left_alone(self):
        from wafer import SyncSession

        s = SyncSession(headers={"Accept": "text/html", "Accept-Language": "fr"})
        assert s._build_client_kwargs()["headers"]["Accept"] == "text/html"
        # Even one equal to a Chrome version's own: the caller chose it.
        for major in (154, 158):
            accept = chrome_navigation_accept(major)
            s = SyncSession(headers={"Accept": accept})
            assert s._build_client_kwargs()["headers"]["Accept"] == accept
            older = SyncSession(
                emulation=Emulation.Chrome153, headers={"Accept": accept}
            )
            assert older._build_client_kwargs()["headers"]["Accept"] == accept

    def test_default_presents_159_over_chrome154(self):
        from wafer import SyncSession

        s = SyncSession()
        headers = s._build_client_kwargs()["headers"]
        assert s.emulation == Emulation.Chrome154
        assert "Chrome/159.0.0.0" in headers["User-Agent"]
        assert headers["sec-ch-ua"] == (
            '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"'
        )

    def test_auto_sec_ch_ua_overrides_user_header(self):
        """Auto-generated sec-ch-ua must override user-provided headers.

        Mismatched sec-ch-ua vs TLS fingerprint is a detection signal,
        so the auto-generated value (matching the Emulation profile) wins.
        The override happens at client construction time (in
        _build_client_kwargs), so _build_headers returns an empty delta
        for sec-ch-ua (it's already correct at client level).
        """
        from wafer import SyncSession

        s = SyncSession(headers={"sec-ch-ua": "custom-bad-value"})
        # Client-level headers should have the correct sec-ch-ua
        client_kwargs = s._build_client_kwargs()
        assert client_kwargs["headers"]["sec-ch-ua"] != "custom-bad-value"
        assert '"159"' in client_kwargs["headers"]["sec-ch-ua"]
        # Per-request delta should NOT include sec-ch-ua (already correct)
        built = s._build_headers("https://example.com")
        assert "sec-ch-ua" not in built

    def test_browser_solve_override_reaches_client_headers(self):
        """After a browser solve, the client sends the browser's exact UA +
        client hints so UA/CH-bound cookies (cf_clearance) validate."""
        from wafer import SyncSession

        ua155 = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/155.0.0.0 Safari/537.36"
        )
        s = SyncSession()
        s._fingerprint.pin_to_browser(ua155, 155, "155.0.8059.26")
        client_kwargs = s._build_client_kwargs()
        headers = client_kwargs["headers"]
        # TLS emulation stays at the newest wreq profile...
        assert s._fingerprint.current == Emulation.Chrome154
        assert isinstance(client_kwargs["emulation"], Emulation)
        # ...but the wire identity is the solving browser's Chrome155.
        assert headers["User-Agent"] == ua155
        assert '"155"' in headers["sec-ch-ua"]
        # High-entropy hints go per request, to origins that asked for them.
        assert "sec-ch-ua-full-version-list" not in headers
        s._accept_ch["https://example.com:443"] = frozenset(
            {"sec-ch-ua-full-version-list"}
        )
        built = s._build_headers("https://example.com/")
        assert "155.0.8059.26" in built["sec-ch-ua-full-version-list"]
        assert s.fingerprint_envelope()["user_agent"] == ua155

    def test_user_supplied_ua_wins_over_solve_override(self):
        """An explicit session User-Agent is not clobbered by a solve."""
        from wafer import SyncSession

        s = SyncSession(headers={"User-Agent": "custom-ua"})
        s._fingerprint.pin_to_browser("browser-ua", 154, "154.0.8037.58")
        headers = s._build_client_kwargs()["headers"]
        assert headers["User-Agent"] == "custom-ua"


class TestEmulationFamily:
    """Family classification across Chrome/Edge/Firefox/Opera/Safari."""

    def test_chrome_family(self):
        assert emulation_family(Emulation.Chrome147) == "chrome"

    def test_edge_family(self):
        assert emulation_family(Emulation.Edge147) == "edge"

    def test_firefox_family(self):
        assert emulation_family(Emulation.Firefox149) == "firefox"

    def test_opera_family(self):
        assert emulation_family(Emulation.Opera130) == "opera"

    def test_safari_family(self):
        assert emulation_family(Emulation.Safari26) == "safari"

    def test_major_version_chrome(self):
        assert emulation_major_version(Emulation.Chrome147) == 147

    def test_major_version_firefox(self):
        assert emulation_major_version(Emulation.Firefox149) == 149

    def test_major_version_edge(self):
        assert emulation_major_version(Emulation.Edge147) == 147

    def test_firefox_android_variant(self):
        # Variant profile (digits not immediately after "Firefox") must
        # classify into the firefox base family, not fall back to Chrome.
        assert emulation_family(Emulation.FirefoxAndroid135) == "firefox"
        assert emulation_major_version(Emulation.FirefoxAndroid135) == 135

    def test_firefox_private_variant(self):
        assert emulation_family(Emulation.FirefoxPrivate136) == "firefox"
        assert emulation_major_version(Emulation.FirefoxPrivate136) == 136

    def test_safari_ios_variant(self):
        # SafariIos26_2 -> safari v26 (digits after "Ios", not "Safari").
        assert emulation_family(Emulation.SafariIos26_2) == "safari"
        assert emulation_major_version(Emulation.SafariIos26_2) == 26

    def test_safari_ipad_variants(self):
        # Both casings wreq uses: "IPad" and "Ipad".
        assert emulation_family(Emulation.SafariIPad18) == "safari"
        assert emulation_family(Emulation.SafariIpad26_2) == "safari"

    def test_okhttp_classifies_as_none(self):
        # OkHttp is not a browser family and sends no client hints.
        assert emulation_family(Emulation.OkHttp5) is None

    def test_all_profiles_classify_sensibly(self):
        # Every wreq Emulation profile must classify into the family its
        # repr name starts with (or None for OkHttp / random). A variant
        # like FirefoxAndroid135 must NOT silently fall back to Chrome.
        prefixes = {
            "Chrome": "chrome",
            "Edge": "edge",
            "Firefox": "firefox",
            "Opera": "opera",
            "Safari": "safari",
        }
        for name in dir(Emulation):
            if name.startswith("_") or name == "random":
                continue
            em = getattr(Emulation, name)
            fam = emulation_family(em)
            expected = None
            for prefix, family in prefixes.items():
                if name.startswith(prefix):
                    expected = family
                    break
            assert fam == expected, (
                f"{name!r} classified as {fam!r}, expected {expected!r}"
            )


class TestPublicSecChUa:
    """The public sec_ch_ua wrapper, used by external tooling."""

    def test_default_brand_is_chrome(self):
        # Public wrapper matches the internal generator for Chrome.
        assert sec_ch_ua(147) == generate_sec_ch_ua(147)

    def test_edge_brand_token(self):
        result = sec_ch_ua(147, brand="Microsoft Edge")
        assert '"Microsoft Edge";v="147"' in result
        assert '"Chromium";v="147"' in result
        assert "Google Chrome" not in result

    def test_edge_brand_matches_internal(self):
        assert sec_ch_ua(147, brand="Microsoft Edge") == generate_sec_ch_ua(
            147, brand="Microsoft Edge"
        )


class TestFamilyHeaders:
    """Per-family navigation header envelope."""

    def test_firefox_no_sec_ch_ua_and_short_accept(self):
        env = family_headers("firefox")
        # Firefox 132+ navigation Accept (MDN-authoritative, wire-verified).
        assert env["Accept"] == (
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        )
        # Firefox uses q=0.5 in Accept-Language (not Chrome's q=0.9).
        assert env["Accept-Language"] == "en-US,en;q=0.5"
        # No sec-ch-ua keys in the Firefox envelope.
        assert not any(k.lower().startswith("sec-ch-ua") for k in env)
        # No Chrome-only signed-exchange token.
        assert "application/signed-exchange" not in env["Accept"]

    def test_edge_uses_chrome_accept(self):
        # Edge is Chromium: the navigation Accept of its Chromium version
        # (Edge148 predates image/jxl, which Chrome names from 156).
        assert family_headers("edge")["Accept"] == chrome_navigation_accept(148)
        assert family_headers("chrome")["Accept"] == chrome_navigation_accept(159)

    def test_safari_short_accept_no_zstd_no_nav_headers(self):
        # wreq's Safari Emulation profiles (desktop + mobile iOS/iPad) get
        # the short WebKit Accept, q=0.9 Accept-Language, no zstd, and no
        # navigation-only headers. Wire-verified 2026-06-12.
        env = family_headers("safari")
        assert env["Accept"] == (
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        )
        assert env["Accept-Language"] == "en-US,en;q=0.9"
        assert env["Accept-Encoding"] == "gzip, deflate, br"  # no zstd
        assert "Cache-Control" not in env
        assert "Upgrade-Insecure-Requests" not in env
        assert not any(k.lower().startswith("sec-ch-ua") for k in env)
        # No Chromium-only signed-exchange / image-format tokens.
        assert "application/signed-exchange" not in env["Accept"]
        assert "image/avif" not in env["Accept"]

    def test_a_two_digit_safari_minor_offers_zstd(self):
        # 26.10 is newer than 26.3, though "26.10" < "26.3" as strings.
        from wafer._safari import SafariIdentity

        with (
            patch("wafer._safari._VERSIONS", ["26.10"]),
            patch("wafer._safari._VERSION_WEIGHTS", [1]),
        ):
            identity = SafariIdentity()
        assert "zstd" in identity.client_headers()["Accept-Encoding"]

    def test_unknown_family_returns_none(self):
        # Opera has its own wreq-native hints; None has no envelope.
        assert family_headers("opera") is None
        assert family_headers(None) is None


class TestEmulationUserAgent:
    """UA reconstruction mirrors what wreq sends per family."""

    def test_chrome_ua(self):
        ua = emulation_user_agent(Emulation.Chrome147)
        assert "Chrome/147.0.0.0" in ua
        assert "Edg/" not in ua

    def test_edge_ua_has_edg_token(self):
        ua = emulation_user_agent(Emulation.Edge147)
        assert "Chrome/147.0.0.0" in ua
        assert "Edg/147" in ua

    def test_firefox_ua(self):
        ua = emulation_user_agent(Emulation.Firefox149)
        assert "Firefox/149.0" in ua
        assert "rv:149.0" in ua
        assert "Gecko/20100101" in ua

    def test_safari_not_reconstructed(self):
        # Safari uses its own identity module, not this path.
        assert emulation_user_agent(Emulation.Safari26) is None


class TestFingerprintManagerFamilies:
    """sec_ch_ua_headers() is family-aware."""

    def test_edge_sends_microsoft_edge_brand(self):
        fm = FingerprintManager(initial=Emulation.Edge147)
        headers = fm.sec_ch_ua_headers()
        assert '"Microsoft Edge";v="147"' in headers["sec-ch-ua"]
        assert "sec-ch-ua-full-version-list" in headers
        assert "Microsoft Edge" in headers["sec-ch-ua-full-version-list"]

    def test_firefox_sends_no_client_hints(self):
        fm = FingerprintManager(initial=Emulation.Firefox149)
        assert fm.sec_ch_ua_headers() == {}

    def test_opera_sends_no_client_hints(self):
        # Opera hints are injected accurately by wreq's own Emulation;
        # wafer must NOT emit its own (wrong) Opera-GREASE hints, which
        # would clobber wreq's correct ones. Wire-verified 2026-06-12.
        fm = FingerprintManager(initial=Emulation.Opera130)
        assert fm.sec_ch_ua_headers() == {}

    def test_chrome_unchanged(self):
        fm = FingerprintManager(initial=Emulation.Chrome147)
        headers = fm.sec_ch_ua_headers()
        assert '"Google Chrome";v="147"' in headers["sec-ch-ua"]

    def test_edge_brand_carries_edge_build_not_chrome(self):
        # The "Microsoft Edge" brand must carry Edge's OWN build number,
        # NOT Chrome's. Edge147 = 147.0.3912.51, Chrome147 = 147.0.7727.24.
        fm = FingerprintManager(initial=Emulation.Edge147)
        h = fm.sec_ch_ua_headers()
        edge_build, edge_patch = _EDGE_BUILDS[147]
        chrome_build, _ = _CHROME_BUILDS[147]
        edge_full = f"147.0.{edge_build}.{edge_patch}"
        # sec-ch-ua-full-version is the Edge brand build.
        assert h["sec-ch-ua-full-version"] == f'"{edge_full}"'
        assert edge_build != chrome_build  # genuinely different series
        fvl = h["sec-ch-ua-full-version-list"]
        # Microsoft Edge brand -> Edge build; Chromium brand -> Chrome build.
        assert f'"Microsoft Edge";v="{edge_full}"' in fvl
        assert f'"Chromium";v="{full_version(147)}"' in fvl
        # Chrome's build must NOT appear on the Microsoft Edge brand.
        assert f'"Microsoft Edge";v="{full_version(147)}"' not in fvl


class TestFingerprintEnvelope:
    """build_fingerprint_envelope() and session.fingerprint_envelope()."""

    def test_chrome_envelope_coherent(self):
        env = build_fingerprint_envelope(
            Emulation.Chrome147, "ua-string"
        )
        assert env["family"] == "chrome"
        assert env["emulation"] == "Profile.Chrome147"
        assert env["user_agent"] == "ua-string"
        assert '"Google Chrome";v="147"' in env["sec_ch_ua"]
        assert env["sec_ch_ua_mobile"] == "?0"
        assert env["user_agent_data"]["mobile"] is False
        assert any(
            b["brand"] == "Google Chrome"
            for b in env["user_agent_data"]["brands"]
        )

    def test_envelope_honors_browser_solve_override(self):
        # A browser solve pins Chrome149's TLS but presents Chrome150 hints;
        # the envelope snapshot must match the wire, not the Emulation default.
        env = build_fingerprint_envelope(
            Emulation.Chrome149,
            "ua150",
            ch_major_version=150,
            ch_full_version="150.0.7871.125",
        )
        assert env["emulation"] == "Profile.Chrome149"  # TLS profile unchanged
        assert '"150"' in env["sec_ch_ua"]
        assert '"149"' not in env["sec_ch_ua"]
        assert "150.0.7871.125" in env["full_version_list"]
        fvl = env["user_agent_data"]["fullVersionList"]
        chrome = [b for b in fvl if b["brand"] == "Google Chrome"]
        assert chrome and chrome[0]["version"] == "150.0.7871.125"

    def test_envelope_without_override_unchanged(self):
        # Regression: default (no override) still reflects the Emulation.
        env = build_fingerprint_envelope(Emulation.Chrome149, "ua")
        assert '"149"' in env["sec_ch_ua"]

    def test_envelope_lone_full_version_override_dropped(self):
        # A full-build override without its major would desync major vs build;
        # supplied alone it must be ignored (falls back to the Emulation build).
        env = build_fingerprint_envelope(
            Emulation.Chrome149, "ua", ch_full_version="150.0.7871.125"
        )
        assert '"149"' in env["sec_ch_ua"]
        assert "150.0.7871.125" not in env["full_version_list"]

    def test_envelope_override_ignored_for_non_chrome(self):
        # The overrides are Chrome-only (wafer's solver is always Chromium).
        # An Edge emulation must ignore them and keep Edge's distinct build,
        # never collapsing "Microsoft Edge" and "Chromium" to one build.
        env = build_fingerprint_envelope(
            Emulation.Edge147,
            "ua",
            ch_major_version=150,
            ch_full_version="150.0.7871.125",
        )
        assert "150" not in env["sec_ch_ua"]
        assert '"Microsoft Edge";v="147"' in env["sec_ch_ua"]
        assert "150.0.7871.125" not in env["full_version_list"]

    def test_edge_envelope_brand(self):
        env = build_fingerprint_envelope(Emulation.Edge147)
        assert env["family"] == "edge"
        assert '"Microsoft Edge";v="147"' in env["sec_ch_ua"]
        assert any(
            b["brand"] == "Microsoft Edge"
            for b in env["user_agent_data"]["brands"]
        )

    def test_edge_envelope_full_version_list_uses_edge_build(self):
        env = build_fingerprint_envelope(Emulation.Edge147)
        edge_build, edge_patch = _EDGE_BUILDS[147]
        edge_full = f"147.0.{edge_build}.{edge_patch}"
        fvl = env["full_version_list"]
        assert f'"Microsoft Edge";v="{edge_full}"' in fvl
        assert f'"Chromium";v="{full_version(147)}"' in fvl
        # navigator.userAgentData.fullVersionList carries the Edge build too.
        ms = [
            b for b in env["user_agent_data"]["fullVersionList"]
            if b["brand"] == "Microsoft Edge"
        ]
        assert ms and ms[0]["version"] == edge_full

    def test_edge_ua_reduces_the_edg_token(self):
        # Real Edge reduces Edg/ like Chrome/ (Microsoft's UA guidance:
        # "Edg/120.0.0.0"), and wreq's Edge148 sends that too. The real build
        # belongs only in the client hints.
        ua = emulation_user_agent(Emulation.Edge148)
        assert ua.endswith("Chrome/148.0.0.0 Safari/537.36 Edg/148.0.0.0")
        edge_build, _ = _EDGE_BUILDS[148]
        assert str(edge_build) not in ua

    def test_opera_envelope_no_client_hints_but_family_opera(self):
        env = build_fingerprint_envelope(Emulation.Opera130)
        assert env["family"] == "opera"
        assert env["sec_ch_ua"] is None
        assert env["full_version_list"] is None
        assert env["user_agent_data"] is None

    def test_firefox_envelope_no_client_hints(self):
        env = build_fingerprint_envelope(Emulation.Firefox149)
        assert env["family"] == "firefox"
        assert env["sec_ch_ua"] is None
        assert env["sec_ch_ua_mobile"] is None
        assert env["sec_ch_ua_platform"] is None
        assert env["full_version_list"] is None
        assert env["platform_version"] is None
        assert env["user_agent_data"] is None

    def test_session_envelope_chrome(self):
        from wafer import SyncSession

        s = SyncSession()
        env = s.fingerprint_envelope()
        assert env["family"] == "chrome"
        assert env["emulation"] == "Profile.Chrome154"
        assert "Chrome/159.0.0.0" in env["user_agent"]
        assert '"159"' in env["sec_ch_ua"]

    def test_session_envelope_firefox(self):
        from wafer import SyncSession

        s = SyncSession(emulation=Emulation.Firefox149)
        env = s.fingerprint_envelope()
        assert env["family"] == "firefox"
        assert env["sec_ch_ua"] is None
        assert "Firefox/149.0" in env["user_agent"]

    def test_session_envelope_edge(self):
        from wafer import SyncSession

        s = SyncSession(emulation=Emulation.Edge147)
        env = s.fingerprint_envelope()
        assert env["family"] == "edge"
        assert '"Microsoft Edge";v="147"' in env["sec_ch_ua"]
        assert "Edg/147" in env["user_agent"]

    def test_session_envelope_uses_user_supplied_ua(self):
        from wafer import SyncSession

        s = SyncSession(headers={"User-Agent": "my-custom-ua"})
        env = s.fingerprint_envelope()
        assert env["user_agent"] == "my-custom-ua"

    def test_public_envelope_exported(self):
        import wafer

        assert wafer.build_fingerprint_envelope is build_fingerprint_envelope
        assert callable(wafer.sec_ch_ua)
        assert callable(wafer.full_version)
        assert callable(wafer.emulation_family)


class TestSessionFamilyHeaders:
    """Session-level per-family header envelope wiring."""

    def test_firefox_session_no_sec_ch_ua(self):
        from wafer import SyncSession

        s = SyncSession(emulation=Emulation.Firefox149)
        headers = s._build_client_kwargs()["headers"]
        assert not any(
            k.lower().startswith("sec-ch-ua") for k in headers
        )
        assert headers["Accept"] == (
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        )
        assert headers["Accept-Language"] == "en-US,en;q=0.5"

    def test_edge_session_microsoft_edge_brand(self):
        from wafer import SyncSession

        s = SyncSession(emulation=Emulation.Edge147)
        headers = s._build_client_kwargs()["headers"]
        assert '"Microsoft Edge";v="147"' in headers["sec-ch-ua"]
        # Edge is Chromium, shares Chrome's navigation Accept.
        assert "application/signed-exchange" in headers["Accept"]

    def test_user_headers_override_family_envelope(self):
        from wafer import SyncSession

        # Explicit headers= replaces the family envelope entirely.
        s = SyncSession(
            emulation=Emulation.Firefox149,
            headers={"Accept": "custom/accept"},
        )
        assert s.headers["Accept"] == "custom/accept"

    def test_firefox_session_chrome_headers_are_real_chrome(self):
        # _chrome_headers (restored on a rotation that switches back to a
        # Chrome fingerprint) must be the REAL Chrome navigation envelope,
        # NOT the Firefox envelope the session started with. Otherwise a
        # rotated Chrome TLS fingerprint would send Firefox's Accept /
        # "...;q=0.5" Accept-Language - incoherent.
        from wafer import SyncSession
        from wafer._base import DEFAULT_HEADERS

        s = SyncSession(emulation=Emulation.Firefox149)
        # Session headers are the Firefox envelope...
        assert s.headers["Accept-Language"] == "en-US,en;q=0.5"
        # ...but the Chrome-restore headers are the real Chrome envelope.
        assert s._chrome_headers == DEFAULT_HEADERS
        assert s._chrome_headers is not DEFAULT_HEADERS  # a copy

    def test_edge_session_chrome_headers_are_real_chrome(self):
        from wafer import SyncSession
        from wafer._base import DEFAULT_HEADERS

        s = SyncSession(emulation=Emulation.Edge147)
        assert s._chrome_headers == DEFAULT_HEADERS

    def test_user_headers_preserved_as_chrome_headers(self):
        # When the user passes explicit headers=, the documented full-replace
        # contract wins: those headers are what get restored on rotation too.
        from wafer import SyncSession

        custom = {"Accept": "custom/accept", "X-Mine": "1"}
        s = SyncSession(emulation=Emulation.Firefox149, headers=dict(custom))
        assert s._chrome_headers == custom

    def test_switch_to_chrome_uses_real_chrome_headers(self):
        # End-to-end: a Firefox session that rotates to Chrome must end up
        # with the real Chrome navigation headers, not the Firefox envelope.
        from wafer import SyncSession
        from wafer._base import DEFAULT_HEADERS

        s = SyncSession(emulation=Emulation.Firefox149)
        s._switch_to_chrome()
        assert s.headers == DEFAULT_HEADERS
        assert s.headers["Accept-Language"] == "en-US,en;q=0.9"


class TestMobileProfiles:
    """S5: wreq mobile Emulation profiles (iOS/iPad Safari, Android Firefox)."""

    def test_no_mobile_chromium_profile_in_wreq(self):
        # wreq exposes NO mobile Chromium profile, so wafer never invents one
        # or emits sec-ch-ua-mobile: ?1. If wreq ever adds a "ChromeAndroid"
        # member this guard fails -- wire a mobile CH envelope at that point.
        import re

        chromium_mobile = [
            n
            for n in dir(Emulation)
            if "Chrome" in n
            and re.search(r"Android|Mobile|Ios", n, re.I)
        ]
        assert chromium_mobile == []

    def test_safari_ios_is_mobile(self):
        assert emulation_is_mobile(Emulation.SafariIos26_2) is True

    def test_safari_ipad_is_mobile(self):
        assert emulation_is_mobile(Emulation.SafariIPad26) is True
        assert emulation_is_mobile(Emulation.SafariIpad26_2) is True

    def test_firefox_android_is_mobile(self):
        assert emulation_is_mobile(Emulation.FirefoxAndroid135) is True

    def test_desktop_profiles_not_mobile(self):
        assert emulation_is_mobile(Emulation.Chrome147) is False
        assert emulation_is_mobile(Emulation.Firefox149) is False
        assert emulation_is_mobile(Emulation.Edge147) is False
        assert emulation_is_mobile(Emulation.Safari26_2) is False

    def test_mobile_safari_envelope_no_client_hints(self):
        # Mobile Safari: is_mobile True, no sec-ch-ua (Safari sends none,
        # mobile or not), and no mobile Chromium hint.
        env = build_fingerprint_envelope(Emulation.SafariIos26_2, "ios-ua")
        assert env["is_mobile"] is True
        assert env["family"] == "safari"
        assert env["sec_ch_ua"] is None
        assert env["sec_ch_ua_mobile"] is None
        assert env["user_agent_data"] is None

    def test_mobile_firefox_envelope(self):
        env = build_fingerprint_envelope(
            Emulation.FirefoxAndroid135, "android-ua"
        )
        assert env["is_mobile"] is True
        assert env["family"] == "firefox"
        assert env["sec_ch_ua"] is None

    def test_desktop_envelope_is_mobile_false(self):
        env = build_fingerprint_envelope(Emulation.Chrome147, "ua")
        assert env["is_mobile"] is False
        # Chrome still sends its client hints with mobile: ?0.
        assert env["sec_ch_ua_mobile"] == "?0"

    def test_mobile_safari_session_coherent_envelope(self):
        # A SafariIos session serves the Safari header envelope (short Accept,
        # no zstd, no sec-ch-ua), NOT Chrome's DEFAULT_HEADERS, over the
        # mobile Safari TLS shape. The wrong (Chrome) Accept was the bug.
        from wafer import SyncSession

        s = SyncSession(emulation=Emulation.SafariIos26_2)
        headers = s._build_client_kwargs()["headers"]
        assert headers["Accept"] == (
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        )
        assert headers["Accept-Encoding"] == "gzip, deflate, br"  # no zstd
        assert "Cache-Control" not in headers
        assert "Upgrade-Insecure-Requests" not in headers
        assert not any(k.lower().startswith("sec-ch-ua") for k in headers)
        # image/avif is the Chrome tell -- it must NOT leak onto Safari.
        assert "image/avif" not in headers["Accept"]
        env = s.fingerprint_envelope()
        assert env["is_mobile"] is True
        assert env["family"] == "safari"

    def test_mobile_profile_exported(self):
        import wafer

        assert wafer.emulation_is_mobile is emulation_is_mobile


class TestIdentityProfileEnvelopeFamily:
    """fingerprint_envelope() family for non-Emulation identity profiles."""

    def test_dart_envelope_family(self):
        from wafer import Profile, SyncSession

        env = SyncSession(profile=Profile.DART).fingerprint_envelope()
        assert env["family"] == "dart"
        assert env["emulation"] == "dart"
        assert env["sec_ch_ua"] is None

    def test_opera_mini_envelope_family(self):
        from wafer import Profile, SyncSession

        env = SyncSession(profile=Profile.OPERA_MINI).fingerprint_envelope()
        assert env["family"] == "opera_mini"
        assert env["emulation"] == "opera_mini"

    def test_safari_envelope_family(self):
        from wafer import Profile, SyncSession

        env = SyncSession(profile=Profile.SAFARI).fingerprint_envelope()
        assert env["family"] == "safari"


class TestResponseEmulationStamp:
    """resp.emulation reports the serving identity."""

    def test_chrome_response_stamped(self):
        from wafer import SyncSession

        s = SyncSession()
        resp = s._make_response(
            status_code=200,
            headers={},
            url="https://example.com",
            start_time=0.0,
            was_retried=False,
        )
        assert resp.emulation == "Profile.Chrome154"

    def test_firefox_response_stamped(self):
        from wafer import SyncSession

        s = SyncSession(emulation=Emulation.Firefox149)
        resp = s._make_response(
            status_code=200,
            headers={},
            url="https://example.com",
            start_time=0.0,
            was_retried=False,
        )
        assert resp.emulation == "Profile.Firefox149"

    def test_serving_emulation_repr_safari(self):
        from wafer import Profile, SyncSession

        s = SyncSession(profile=Profile.SAFARI)
        assert s._serving_emulation_repr() == "safari"

    def test_serving_emulation_repr_after_safari_rung(self):
        """Default Chrome session rotated onto the ladder's Safari rung
        (_profile is None) still stamps "safari", not None."""
        from wafer import SyncSession

        s = SyncSession()
        s._switch_to_safari()
        assert s._serving_emulation_repr() == "safari"
        env = s.fingerprint_envelope()
        assert env["family"] == "safari"
        assert env["emulation"] == "safari"


class TestWreqEmulation:
    """wreq builds a bare Profile on macOS whatever the host is, so wafer
    builds desktop profiles on the host platform itself."""

    class _Recorder:
        calls: list = []

        def __init__(self, **kwargs):
            TestWreqEmulation._Recorder.calls.append(kwargs)

    @pytest.fixture
    def recorder(self, monkeypatch):
        from wreq import Platform

        import wafer._fingerprint as fp

        self._Recorder.calls = []
        monkeypatch.setattr(fp, "Emulation", self._Recorder)
        monkeypatch.setattr(fp, "_WREQ_HOST_PLATFORM", Platform.Linux)
        return self._Recorder

    @pytest.mark.parametrize(
        "profile",
        [Emulation.Chrome154, Emulation.Edge148, Emulation.Firefox152],
    )
    def test_desktop_profiles_use_host_platform(self, recorder, profile):
        from wreq import Platform

        wreq_emulation(profile)
        (call,) = recorder.calls
        assert call["profile"] == profile
        assert call["platform"] == Platform.Linux
        assert call["headers"] is True

    def test_default_headers_off(self, recorder):
        wreq_emulation(Emulation.Chrome154, default_headers=False)
        assert recorder.calls[0]["headers"] is False

    @pytest.mark.parametrize(
        "profile",
        [
            Emulation.Safari26_4,
            Emulation.SafariIos26_2,
            Emulation.FirefoxAndroid135,
            Emulation.OkHttp5,
        ],
    )
    def test_fixed_platform_profiles_pass_through(self, recorder, profile):
        assert wreq_emulation(profile) is profile
        assert recorder.calls == []

    def test_real_emulation_object(self):
        assert isinstance(wreq_emulation(Emulation.Chrome154), Emulation)


class TestFirefoxLinuxUserAgent:
    def test_linux_token_matches_wreq_firefox(self, monkeypatch):
        import platform

        monkeypatch.setattr(platform, "system", lambda: "Linux")
        ua = emulation_user_agent(Emulation.Firefox151)
        assert ua.startswith("Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:151.0)")


class TestSessionSendsWaferUserAgent:
    """Sessions send wafer's desktop UA, not wreq's, whose literals are wrong
    for some profiles (Edge134-141, Edge146/147, Firefox139 off macOS)."""

    @staticmethod
    def _ua(emulation):
        from wafer import SyncSession

        return SyncSession(emulation=emulation)._build_client_kwargs()["headers"].get(
            "User-Agent"
        )

    def test_edge134_gets_a_real_edge_ua(self):
        assert self._ua(Emulation.Edge134).endswith(
            "Chrome/134.0.0.0 Safari/537.36 Edg/134.0.0.0"
        )

    def test_edge146_ua_is_reduced(self):
        assert self._ua(Emulation.Edge146).endswith("Edg/146.0.0.0")

    def test_firefox139_rv_matches_version(self, monkeypatch):
        import platform

        monkeypatch.setattr(platform, "system", lambda: "Linux")
        ua = self._ua(Emulation.Firefox139)
        assert "rv:139.0" in ua and "Firefox/139.0" in ua

    def test_ua_matches_envelope(self):
        from wafer import SyncSession

        s = SyncSession(emulation=Emulation.Edge146)
        sent = s._build_client_kwargs()["headers"]["User-Agent"]
        assert s.fingerprint_envelope()["user_agent"] == sent

    def test_mobile_profile_keeps_wreq_ua(self):
        assert self._ua(Emulation.FirefoxAndroid135) is None
