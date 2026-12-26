"""Tests for the exported hardened Chromium launch configuration.

These settings were previously inline in ``_ensure_browser`` and untested. They
are now shared with callers that drive their own Playwright, so a regression
here degrades those callers silently: a site that answers a flagged browser
differently gets recorded as a fact about the site.
"""

import json
import os
import subprocess
import sys
import time
from unittest.mock import MagicMock, patch

import pytest

from wafer.browser import (
    BrowserSolver,
    HardenedLaunch,
    hardened_driver_env,
    hardened_launch_config,
    scrub_headless_ua,
)
from wafer.browser._solver import (
    _DRIVER_PRELOAD,
    _HEADLESS_FIX_SCRIPT,
    _OFFLINE_ARGS,
    _SCREENXY_FIX_SCRIPT,
)

_WEBRTC_ARG = "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"


@pytest.fixture(autouse=True)
def _one_display(monkeypatch):
    """The same display on every machine, not the one the suite runs on."""
    from wafer.browser import _solver

    monkeypatch.setattr(_solver, "_HOST_SCREEN", [_solver._DEFAULT_MAC_SCREEN])


class TestHeadlessMode:
    def test_uses_new_headless_and_strips_the_old_flag(self):
        config = hardened_launch_config(headless=True, platform="darwin")
        # Old --headless clamps performance.now to 100us, which a timing loop
        # detects. Both halves matter: adding the new flag is useless while
        # Patchright's default old flag survives.
        assert "--headless=new" in config.args
        assert "--headless" in config.ignore_default_args
        assert "--headless" not in config.args

    def test_headed_never_asks_for_headless(self):
        config = hardened_launch_config(headless=False, platform="darwin")
        assert not any(a.startswith("--headless") for a in config.args)
        assert "--headless" not in config.ignore_default_args

    def test_macos_headless_forces_ten_bit_color(self):
        config = hardened_launch_config(headless=True, platform="darwin")
        assert "--force-color-profile=scrgb-linear" in config.args

    def test_non_macos_headless_omits_the_macos_color_profile(self):
        config = hardened_launch_config(headless=True, platform="linux")
        assert "--force-color-profile=scrgb-linear" not in config.args

    def test_linux_headed_starts_maximized(self):
        config = hardened_launch_config(headless=False, platform="linux")
        assert "--start-maximized" in config.args

    def test_linux_headless_does_not_start_maximized(self):
        config = hardened_launch_config(headless=True, platform="linux")
        assert "--start-maximized" not in config.args


class TestLanguages:
    def test_accept_lang_set_natively_on_every_platform(self):
        # Through the launch, not the CDP UA override: an override's
        # acceptLanguage sends Accept-Language right after User-Agent instead
        # of last, and homedepot.com's Akamai denied every such Linux or
        # Windows navigation outright (2026-11-03).
        for platform in ("darwin", "linux", "win32"):
            for headless in (True, False):
                config = hardened_launch_config(
                    headless=headless, platform=platform
                )
                assert "--accept-lang=en-US,en" in config.args


class TestAutomationSignals:
    def test_enable_automation_stripped_in_both_modes(self):
        # The single strongest signal: it removes chrome.runtime and sets
        # internal automation state.
        for headless in (True, False):
            config = hardened_launch_config(headless=headless, platform="darwin")
            assert "--enable-automation" in config.ignore_default_args

    def test_playwright_srgb_override_stripped_in_both_modes(self):
        for headless in (True, False):
            config = hardened_launch_config(headless=headless, platform="darwin")
            assert "--force-color-profile=srgb" in config.ignore_default_args

    def test_webdriver_blink_feature_disabled_in_both_modes(self):
        for headless in (True, False):
            config = hardened_launch_config(headless=headless, platform="darwin")
            assert "--disable-blink-features=AutomationControlled" in config.args


class TestGpuBackend:
    def test_macos_selects_metal(self):
        config = hardened_launch_config(headless=True, platform="darwin")
        assert "--use-angle=metal" in config.args

    def test_linux_with_a_gpu_pins_mesa_opengl(self):
        # Automatic ANGLE selection can resolve to gl=none under Xvfb, which
        # removes WebGL entirely.
        config = hardened_launch_config(headless=True, platform="linux", gpu=True)
        assert "--use-angle=gl" in config.args
        assert "--ignore-gpu-blocklist" in config.args
        assert "--use-angle=swiftshader" not in config.args

    @pytest.mark.parametrize("headless", [True, False])
    def test_linux_without_a_gpu_uses_swiftshader(self, headless):
        # Mesa's OpenGL driver is then llvmpipe, which Akamai refused 6 of 6
        # at homedepot.com under Xvfb; SwiftShader passed 4 of 4 (2026-10-08).
        config = hardened_launch_config(
            headless=headless, platform="linux", gpu=False
        )
        assert "--use-gl=angle" in config.args
        assert "--use-angle=swiftshader" in config.args
        assert "--enable-unsafe-swiftshader" in config.args
        # For WebGL only: painting whole pages with it, mouser.com's product
        # page took render() past its 85 s (2026-12-25).
        assert "--disable-gpu-compositing" in config.args
        assert "--use-angle=gl" not in config.args
        assert "--ignore-gpu-blocklist" not in config.args

    @pytest.mark.parametrize("available", [True, False])
    def test_linux_default_follows_the_render_node(self, available):
        with patch(
            "wafer.browser._solver._linux_gpu_available", return_value=available
        ):
            config = hardened_launch_config(headless=False, platform="linux")
        assert ("--use-angle=gl" in config.args) is available
        assert ("--use-angle=swiftshader" in config.args) is not available

    def test_gpu_is_ignored_off_linux(self):
        for gpu in (True, False, None):
            config = hardened_launch_config(headless=True, platform="darwin", gpu=gpu)
            assert "--use-angle=metal" in config.args
            assert "--use-angle=swiftshader" not in config.args
            assert "--use-angle=gl" not in config.args


class TestLinuxGpuAvailable:
    def test_no_dri_directory_means_no_gpu(self, tmp_path):
        from wafer.browser import _solver

        with patch.object(_solver, "_DRI_DIR", str(tmp_path / "missing")):
            assert _solver._linux_gpu_available() is False

    def test_card_node_alone_is_not_a_render_node(self, tmp_path):
        from wafer.browser import _solver

        (tmp_path / "card0").write_text("")
        with patch.object(_solver, "_DRI_DIR", str(tmp_path)):
            assert _solver._linux_gpu_available() is False

    def test_accessible_render_node_is_a_gpu(self, tmp_path):
        from wafer.browser import _solver

        (tmp_path / "renderD128").write_text("")
        with patch.object(_solver, "_DRI_DIR", str(tmp_path)):
            assert _solver._linux_gpu_available() is True

    def test_render_node_without_permission_is_not_a_gpu(self, tmp_path):
        from wafer.browser import _solver

        (tmp_path / "renderD128").write_text("")
        with (
            patch.object(_solver, "_DRI_DIR", str(tmp_path)),
            patch.object(_solver.os, "access", return_value=False),
        ):
            assert _solver._linux_gpu_available() is False

    def test_gpu_forced_on_every_platform(self):
        for platform in ("darwin", "linux", "win32"):
            config = hardened_launch_config(headless=True, platform=platform)
            assert "--enable-gpu" in config.args
            assert "--use-gl=angle" in config.args

    @pytest.mark.parametrize("headless", [True, False])
    @pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
    def test_updater_scheduler_disabled_everywhere(self, platform, headless):
        # Chrome's 19s updater wake held Playwright's stdio pipes open and made
        # every later close take 17-26s (Chromium issue 481087595).
        config = hardened_launch_config(headless=headless, platform=platform)
        assert "--disable-updater-scheduler" in config.args


class TestProxyUdpContainment:
    def test_proxied_disables_page_controlled_udp(self):
        config = hardened_launch_config(headless=True, proxied=True, platform="darwin")
        assert "--disable-quic" in config.args
        assert _WEBRTC_ARG in config.args

    def test_direct_launch_fingerprint_stays_unchanged(self):
        # Omitted for direct browsers on purpose: the switches are a fingerprint
        # difference, and there is no proxy for UDP to leak around.
        config = hardened_launch_config(headless=True, proxied=False, platform="darwin")
        assert "--disable-quic" not in config.args
        assert _WEBRTC_ARG not in config.args

    def test_proxied_is_the_only_difference(self):
        direct = hardened_launch_config(headless=True, proxied=False, platform="darwin")
        proxied = hardened_launch_config(headless=True, proxied=True, platform="darwin")
        assert set(proxied.args) - set(direct.args) == {"--disable-quic", _WEBRTC_ARG}
        assert direct.ignore_default_args == proxied.ignore_default_args

    def test_only_direct_switches_off_the_system_proxy(self):
        # --no-proxy-server overrides the --proxy-server Playwright's launch
        # proxy= adds, so a caller who never asks for it keeps their proxy,
        # and asking for it beside a proxy is refused.
        plain = hardened_launch_config(headless=True, platform="darwin")
        direct = hardened_launch_config(headless=True, direct=True, platform="darwin")
        assert "--no-proxy-server" not in plain.args
        assert set(direct.args) - set(plain.args) == {"--no-proxy-server"}
        with pytest.raises(ValueError, match="proxied"):
            hardened_launch_config(headless=True, direct=True, proxied=True)


class TestHeadlessUserAgentSwitch:
    """Chrome builds "HeadlessChrome" into its default UA from --headless.

    That default reaches every target no CDP session overrides before it runs:
    a service worker's script fetch and navigator.userAgent, and all of a
    shared worker. Only the command line reaches those.
    """

    def test_headless_puts_the_scrubbed_ua_on_the_command_line(self):
        raw = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) HeadlessChrome/154.0.0.0 Safari/537.36"
        )
        config = hardened_launch_config(
            headless=True, platform="darwin", user_agent=raw
        )
        assert f"--user-agent={raw.replace('HeadlessChrome', 'Chrome')}" in config.args
        assert not any("HeadlessChrome" in a for a in config.args)

    def test_headed_never_overrides_the_ua(self):
        # Headed Chrome's own UA is right, and a command-line UA makes Chrome
        # send only low-entropy client hints by default.
        config = hardened_launch_config(
            headless=False, platform="darwin", user_agent="Mozilla/5.0 Chrome/154"
        )
        assert not any(a.startswith("--user-agent") for a in config.args)

    def test_no_ua_means_no_switch(self):
        config = hardened_launch_config(headless=True, platform="darwin")
        assert not any(a.startswith("--user-agent") for a in config.args)

    def test_the_ua_is_the_only_difference(self):
        plain = hardened_launch_config(headless=True, platform="darwin")
        with_ua = hardened_launch_config(
            headless=True, platform="darwin", user_agent="Mozilla/5.0 Chrome/154"
        )
        assert set(with_ua.args) - set(plain.args) == {
            "--user-agent=Mozilla/5.0 Chrome/154"
        }
        assert plain.init_scripts == with_ua.init_scripts


class TestDeviceScaleFactor:
    def test_headed_keeps_the_display_ratio(self):
        config = hardened_launch_config(headless=False, platform="darwin")
        assert not any(a.startswith("--force-device-scale-factor") for a in config.args)

    def test_other_platforms_keep_the_default_ratio(self):
        for platform in ("linux", "win32"):
            config = hardened_launch_config(headless=True, platform=platform)
            assert not any(
                a.startswith("--force-device-scale-factor") for a in config.args
            )


class TestInitScripts:
    def test_headless_ships_the_geometry_patch(self):
        config = hardened_launch_config(headless=True, platform="darwin")
        assert _HEADLESS_FIX_SCRIPT in config.init_scripts

    def test_headed_ships_no_scripts(self):
        config = hardened_launch_config(headless=False, platform="darwin")
        assert config.init_scripts == ()

    def test_screenxy_patch_is_never_shipped(self):
        # It is only correct on a Chrome whose event descriptors are already
        # wrong, which wafer establishes with a real-input probe at solve time.
        # Shipping it in a static config double-counts the window offset.
        for headless in (True, False):
            for platform in ("darwin", "linux"):
                config = hardened_launch_config(headless=headless, platform=platform)
                assert _SCREENXY_FIX_SCRIPT not in config.init_scripts


class TestScrubHeadlessUa:
    def test_replaces_the_headless_token(self):
        raw = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) HeadlessChrome/147.0.7727.15 Safari/537.36"
        )
        scrubbed = scrub_headless_ua(raw)
        assert "Headless" not in scrubbed
        assert "Chrome/147.0.7727.15" in scrubbed

    def test_leaves_a_headed_ua_untouched(self):
        raw = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
        )
        assert scrub_headless_ua(raw) == raw

    def test_preserves_the_real_version(self):
        # Composing a UA instead of scrubbing the launched browser's own value
        # is how version skew gets introduced.
        assert "150.0.7871.125" in scrub_headless_ua("HeadlessChrome/150.0.7871.125")

    def test_empty_input_is_returned_unchanged(self):
        assert scrub_headless_ua("") == ""


class TestImmutability:
    def test_config_is_frozen_and_hashable(self):
        config = hardened_launch_config(headless=True, platform="darwin")
        assert isinstance(config, HardenedLaunch)
        # Tuples, so a caller cannot mutate the shared configuration in place.
        assert isinstance(config.args, tuple)
        assert isinstance(config.ignore_default_args, tuple)
        assert isinstance(config.init_scripts, tuple)
        hash(config)

    def test_repeated_calls_agree(self):
        first = hardened_launch_config(headless=True, platform="darwin")
        second = hardened_launch_config(headless=True, platform="darwin")
        assert first == second


_RAW_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) HeadlessChrome/149.0.0.0 Safari/537.36"
)
_SCRUBBED_UA = _RAW_UA.replace("HeadlessChrome", "Chrome")


def _browser_reporting(ua):
    browser = MagicMock()
    browser.version = "149.0.7827.201"
    browser.new_page.return_value.evaluate.return_value = ua
    return browser


class TestSolverUsesTheSharedConfig:
    """The solver must launch with exactly what the exported function returns.

    Without this, the extraction can drift back apart and callers would harden
    against a configuration wafer itself no longer uses.
    """

    def _launch(self, *, headless, browsers, known_ua=None, timezone=None):
        solver = BrowserSolver(headless=headless, timezone=timezone)
        solver._browser_ua = known_ua
        playwright = MagicMock()
        playwright.chromium.launch.side_effect = browsers
        with (
            patch("patchright.sync_api.sync_playwright") as sync_playwright,
            patch.object(solver, "_ensure_browser_installed"),
            patch.object(
                solver, "_expected_browser_version", return_value="149.0.7827.201"
            ),
            patch.object(solver, "_browser_executable", return_value="/bin/chrome"),
        ):
            sync_playwright.return_value.start.return_value = playwright
            solver._ensure_browser()
        return solver, playwright.chromium.launch.call_args_list

    def test_missing_user_agent_fails_loudly(self):
        # A headless browser whose UA cannot be read leaves nothing to put on
        # the command line, and every target would carry "HeadlessChrome".
        solver = BrowserSolver(headless=True)
        playwright = MagicMock()
        playwright.chromium.launch.return_value = _browser_reporting(None)
        try:
            with (
                patch("patchright.sync_api.sync_playwright") as sync_playwright,
                patch.object(solver, "_ensure_browser_installed"),
                patch.object(
                    solver, "_expected_browser_version", return_value="149.0.7827.201"
                ),
                patch.object(solver, "_browser_executable", return_value="/bin/chrome"),
            ):
                sync_playwright.return_value.start.return_value = playwright
                with pytest.raises(RuntimeError, match="did not report a user agent"):
                    solver._ensure_browser()
        finally:
            solver.close()

    def _linux_launch(self, *, gpu, renderers):
        browsers = []
        for renderer in renderers:
            browser = MagicMock()
            browser.version = "149.0.7827.201"
            browser.new_page.return_value.evaluate.return_value = renderer
            browsers.append(browser)
        with (
            patch("wafer.browser._solver.sys.platform", "linux"),
            patch("wafer.browser._solver._linux_gpu_available", return_value=gpu),
        ):
            return self._launch(headless=False, browsers=browsers)

    def test_linux_without_a_gpu_launches_on_swiftshader_once(self):
        solver, launches = self._linux_launch(gpu=False, renderers=["unused"])
        try:
            assert len(launches) == 1
            assert "--use-angle=swiftshader" in launches[0].kwargs["args"]
            assert solver._linux_gpu is False
        finally:
            solver.close()

    def test_linux_gpu_keeps_mesa_when_it_renders_on_the_gpu(self):
        solver, launches = self._linux_launch(
            gpu=True,
            renderers=["ANGLE (Intel, Mesa Intel(R) UHD Graphics 630, OpenGL 4.6)"],
        )
        try:
            assert len(launches) == 1
            assert "--use-angle=gl" in launches[0].kwargs["args"]
            assert solver._linux_gpu is True
        finally:
            solver.close()

    def test_linux_render_node_that_still_gives_llvmpipe_relaunches(self):
        solver, launches = self._linux_launch(
            gpu=True,
            renderers=[
                "ANGLE (Mesa/X.org, llvmpipe (LLVM 15.0.6 256 bits), OpenGL 4.5)",
                "unused",
            ],
        )
        try:
            assert len(launches) == 2
            assert "--use-angle=gl" in launches[0].kwargs["args"]
            assert "--use-angle=swiftshader" in launches[1].kwargs["args"]
            # Kept for the idle relaunch, so the renderer never flips back.
            assert solver._linux_gpu is False
        finally:
            solver.close()

    @pytest.mark.parametrize("headless", [False, True])
    def test_chromeos_is_claimed_from_launch(self, headless):
        with (
            patch("wafer.browser._solver.sys.platform", "linux"),
            patch("wafer.browser._solver._linux_gpu_available", return_value=False),
            patch(
                "wafer.browser._solver._browser_executable_version",
                return_value="159.0.8154.112",
            ),
        ):
            solver = BrowserSolver(headless=headless, platform="chromeos")
            claimed = (
                "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
            )
            playwright = MagicMock()
            playwright.chromium.launch.return_value = _browser_reporting(claimed)
            try:
                with (
                    patch("patchright.sync_api.sync_playwright") as sync_playwright,
                    patch.object(solver, "_ensure_browser_installed"),
                    patch.object(
                        solver, "_browser_executable", return_value="/bin/chrome"
                    ),
                ):
                    sync_playwright.return_value.start.return_value = playwright
                    solver._ensure_browser()
                (launch,) = playwright.chromium.launch.call_args_list
                assert f"--user-agent={claimed}" in launch.kwargs["args"]
                # Chrome OS has no 159: a Chrome of an odd version is
                # presented as the release before it, build number included.
                assert solver.browser_identity == (claimed, "158.0.8127.138")
                assert solver._overrides_user_agent()
            finally:
                solver.close()

    @pytest.mark.parametrize(
        ("host", "platform"), [("darwin", "chromeos"), ("linux", "windows")]
    )
    def test_a_platform_the_host_cannot_present_is_refused(self, host, platform):
        with (
            patch("wafer.browser._solver.sys.platform", host),
            pytest.raises(ValueError, match="platform"),
        ):
            BrowserSolver(platform=platform)

    def test_timezone_reaches_the_browser_process(self):
        # Set the browser process's native clock, rather than a page-only
        # override that can disagree with frames or workers.
        solver = BrowserSolver(headless=False, timezone="America/Toronto")
        playwright = MagicMock()
        playwright.chromium.launch.return_value = _browser_reporting(_SCRUBBED_UA)
        try:
            with (
                patch("patchright.sync_api.sync_playwright") as sync_playwright,
                patch.object(solver, "_ensure_browser_installed"),
                patch.object(
                    solver, "_expected_browser_version", return_value="149.0.7827.201"
                ),
                patch.object(solver, "_browser_executable", return_value="/bin/chrome"),
            ):
                sync_playwright.return_value.start.return_value = playwright
                solver._ensure_browser()
            env = playwright.chromium.launch.call_args.kwargs["env"]
            assert env["TZ"] == "America/Toronto"
            # The rest of the environment is passed through, not replaced.
            assert env["PATH"] == os.environ["PATH"]
        finally:
            solver.close()

    def test_no_timezone_leaves_the_environment_alone(self):
        # On a host whose clock is not UTC (pinned: a CI runner's is).
        with patch("wafer.browser._solver._clock_is_utc", return_value=False):
            solver, launches = self._launch(
                headless=False, browsers=[_browser_reporting(_SCRUBBED_UA)]
            )
        try:
            assert "env" not in launches[0].kwargs
        finally:
            solver.close()

    def test_an_inherited_utc_clock_becomes_london(self, monkeypatch, caplog):
        # Kasada refused every signed call from a UTC browser in a container
        # and accepted every named zone tried (costco.com, 2026-11-03).
        monkeypatch.delenv("TZ", raising=False)
        with patch("wafer.browser._solver._clock_is_utc", return_value=True):
            with caplog.at_level("INFO", logger="wafer"):
                solver, launches = self._launch(
                    headless=False, browsers=[_browser_reporting(_SCRUBBED_UA)]
                )
        try:
            assert launches[0].kwargs["env"]["TZ"] == "Europe/London"
            assert not [r for r in caplog.records if r.levelname == "WARNING"
                        and "UTC" in r.message]
            assert any("runs on Europe/London" in r.message for r in caplog.records)
        finally:
            solver.close()

    def test_an_explicit_timezone_beats_the_utc_replacement(self, monkeypatch):
        monkeypatch.delenv("TZ", raising=False)
        with patch("wafer.browser._solver._clock_is_utc", return_value=True):
            solver, launches = self._launch(
                headless=False,
                browsers=[_browser_reporting(_SCRUBBED_UA)],
                timezone="America/Toronto",
            )
        try:
            assert launches[0].kwargs["env"]["TZ"] == "America/Toronto"
        finally:
            solver.close()

    def test_unknown_timezone_is_refused(self):
        with pytest.raises(ValueError, match="IANA"):
            BrowserSolver(timezone="Toronto")
        with pytest.raises(ValueError, match="IANA"):
            BrowserSolver(timezone=" ")

    @pytest.mark.parametrize("utc", [True, False])
    def test_a_tz_naming_utc_is_kept_and_warns_once(self, utc, monkeypatch, caplog):
        # TZ=UTC is the caller's own choice: kept as it is, and surfaced.
        monkeypatch.setenv("TZ", "UTC" if utc else "America/Toronto")
        with patch("wafer.browser._solver._clock_is_utc", return_value=utc):
            with caplog.at_level("WARNING", logger="wafer"):
                solver, launches = self._launch(
                    headless=False, browsers=[_browser_reporting(_SCRUBBED_UA)]
                )
        try:
            warned = [r for r in caplog.records if "Browser clock is UTC" in r.message]
            assert len(warned) == (1 if utc else 0)
            assert "env" not in launches[0].kwargs
        finally:
            solver.close()

    @staticmethod
    def _no_proxy_environment(monkeypatch):
        # With a proxy variable set a solver takes it (or, on Linux, leaves
        # Chrome to it): only a clean environment launches direct.
        for name in [n for n in os.environ if "proxy" in n.lower()]:
            monkeypatch.delenv(name)

    def test_headed_launch_matches_exported_config(self, monkeypatch):
        self._no_proxy_environment(monkeypatch)
        solver, launches = self._launch(
            headless=False, browsers=[_browser_reporting(_SCRUBBED_UA)]
        )
        try:
            # An unproxied solver launches direct (see hardened_launch_config).
            expected = hardened_launch_config(headless=False, direct=True)
            assert len(launches) == 1
            kwargs = launches[0].kwargs
            assert list(kwargs["args"]) == list(expected.args)
            assert list(kwargs["ignore_default_args"]) == list(
                expected.ignore_default_args
            )
        finally:
            solver.close()

    def test_headless_reads_the_ua_then_relaunches_with_it(self, monkeypatch):
        # Chrome builds "HeadlessChrome" into its own default UA, which service
        # and shared workers read before any CDP session can change it. Only
        # the command line reaches them, so the solver reads the real UA from
        # a first launch and relaunches with it scrubbed.
        self._no_proxy_environment(monkeypatch)
        first = _browser_reporting(_RAW_UA)
        final = _browser_reporting(_SCRUBBED_UA)
        solver, launches = self._launch(headless=True, browsers=[first, final])
        try:
            assert len(launches) == 2
            # The first launch only reads the UA, so it gets no network: its
            # background traffic would otherwise carry HeadlessChrome.
            # Both launches open the solver's one window size.
            viewport = solver._solver_viewport()
            assert list(launches[0].kwargs["args"]) == list(
                hardened_launch_config(headless=True, viewport=viewport).args
            ) + _OFFLINE_ARGS
            # The working launch of an unproxied solver goes direct; the probe
            # keeps its dead proxy, which --no-proxy-server would override.
            expected = hardened_launch_config(
                headless=True, user_agent=_SCRUBBED_UA, viewport=viewport, direct=True
            )
            assert list(launches[1].kwargs["args"]) == list(expected.args)
            assert list(launches[1].kwargs["ignore_default_args"]) == list(
                expected.ignore_default_args
            )
            first.close.assert_called_once()
            assert solver._browser_ua == _SCRUBBED_UA
        finally:
            solver.close()

    def test_only_the_working_launch_uses_the_proxy(self):
        first = _browser_reporting(_RAW_UA)
        final = _browser_reporting(_SCRUBBED_UA)
        solver = BrowserSolver(headless=True, proxy="http://127.0.0.1:8080")
        playwright = MagicMock()
        playwright.chromium.launch.side_effect = [first, final]
        try:
            with (
                patch("patchright.sync_api.sync_playwright") as sync_playwright,
                patch.object(solver, "_ensure_browser_installed"),
                patch.object(
                    solver, "_expected_browser_version", return_value="149.0.7827.201"
                ),
                patch.object(solver, "_browser_executable", return_value="/bin/chrome"),
            ):
                sync_playwright.return_value.start.return_value = playwright
                solver._ensure_browser()
            probe, working = playwright.chromium.launch.call_args_list
            assert "proxy" not in probe.kwargs
            assert "--proxy-server=http://127.0.0.1:9" in probe.kwargs["args"]
            assert working.kwargs["proxy"]["server"].endswith("127.0.0.1:8080")
            assert not any(a in working.kwargs["args"] for a in _OFFLINE_ARGS)
        finally:
            solver.close()

    def test_idle_relaunch_reuses_the_known_ua(self):
        final = _browser_reporting(_SCRUBBED_UA)
        solver, launches = self._launch(
            headless=True, browsers=[final], known_ua=_SCRUBBED_UA
        )
        try:
            assert len(launches) == 1
            assert f"--user-agent={_SCRUBBED_UA}" in launches[0].kwargs["args"]
        finally:
            solver.close()

    def test_relaunch_that_still_says_headless_fails_loudly(self):
        # The switch not taking would leave every target the page session
        # cannot reach announcing HeadlessChrome. Louder is safer than silent.
        solver = BrowserSolver(headless=True)
        playwright = MagicMock()
        playwright.chromium.launch.side_effect = [
            _browser_reporting(_RAW_UA),
            _browser_reporting(_RAW_UA),
        ]
        try:
            with (
                patch("patchright.sync_api.sync_playwright") as sync_playwright,
                patch.object(solver, "_ensure_browser_installed"),
                patch.object(
                    solver, "_expected_browser_version", return_value="149.0.7827.201"
                ),
                patch.object(solver, "_browser_executable", return_value="/bin/chrome"),
            ):
                sync_playwright.return_value.start.return_value = playwright
                with pytest.raises(RuntimeError, match="HeadlessChrome"):
                    solver._ensure_browser()
        finally:
            solver.close()

    def test_headless_pages_harden_workers_on_the_solver_browser(self):
        # Service and shared workers are hardened from page setup, through the
        # browser the solver launched.
        solver = BrowserSolver(headless=True)
        solver._browser = MagicMock()
        solver._browser_ua = _SCRUBBED_UA
        solver._browser_version = "149.0.7827.201"
        page = MagicMock()
        page._wafer_headless_patched = False
        page.viewport_size = {"width": 1440, "height": 900}
        try:
            solver._setup_headless_patches(page)
            solver._browser.new_browser_cdp_session.assert_called_once()
            # The page's own session plus the service-worker holder.
            assert page.context.new_cdp_session.call_count == 2
        finally:
            solver._browser = None
            solver.close()

    def test_headed_launch_opens_no_browser_session(self):
        # Headed Chrome's own identity is already right everywhere.
        browser = _browser_reporting(_SCRUBBED_UA)
        solver, _ = self._launch(headless=False, browsers=[browser])
        try:
            browser.new_browser_cdp_session.assert_not_called()
        finally:
            solver.close()

    @pytest.mark.parametrize("headless", [True, False])
    def test_contexts_carry_no_user_agent(self, headless):
        # Playwright attaches its own metadata to a context-level UA, and
        # cross-site iframes then report architecture x86 and platformVersion
        # 10.15.7 whatever the host.
        solver = BrowserSolver(headless=headless)
        solver._browser = MagicMock()
        solver._browser_ua = _SCRUBBED_UA
        try:
            solver._create_context()
            assert "user_agent" not in solver._browser.new_context.call_args.kwargs
        finally:
            solver._browser = None
            solver.close()

    def test_the_probe_browser_disconnecting_late_leaves_the_solver_ready(self):
        first = _browser_reporting(_RAW_UA)
        final = _browser_reporting(_SCRUBBED_UA)
        solver, _ = self._launch(headless=True, browsers=[first, final])
        try:
            assert solver._runtime_ready.is_set()
            handler = next(
                c.args[1]
                for c in first.on.call_args_list
                if c.args[0] == "disconnected"
            )
            handler()
            assert solver._runtime_ready.is_set()
            current = next(
                c.args[1]
                for c in final.on.call_args_list
                if c.args[0] == "disconnected"
            )
            current()
            assert not solver._runtime_ready.is_set()
        finally:
            solver.close()

    def test_a_failed_post_launch_check_closes_the_browser(self):
        # Left open, the next call would find it connected and skip the
        # UA verification and shared-worker hardening for good.
        final = _browser_reporting(_SCRUBBED_UA)
        final.new_page.return_value.evaluate.side_effect = RuntimeError("crashed")
        solver = BrowserSolver(headless=True)
        solver._browser_ua = _SCRUBBED_UA
        playwright = MagicMock()
        playwright.chromium.launch.side_effect = [final]
        try:
            with (
                patch("patchright.sync_api.sync_playwright") as sync_playwright,
                patch.object(solver, "_ensure_browser_installed"),
                patch.object(
                    solver, "_expected_browser_version", return_value="149.0.7827.201"
                ),
                patch.object(solver, "_browser_executable", return_value="/bin/chrome"),
            ):
                sync_playwright.return_value.start.return_value = playwright
                with pytest.raises(RuntimeError, match="crashed"):
                    solver._ensure_browser()
            assert solver._browser is None
            final.close.assert_called()
        finally:
            solver.close()

    def test_the_driver_starts_with_the_shared_worker_preload(self):
        # Started without it, Playwright resumes every new shared worker
        # ahead of wafer's override (15-17 of 100 wrong for a blob: worker).
        seen = []
        solver = BrowserSolver(headless=False)
        playwright = MagicMock()
        playwright.chromium.launch.side_effect = [_browser_reporting(_SCRUBBED_UA)]

        def start():
            seen.append(os.environ.get("NODE_OPTIONS", ""))
            return playwright

        try:
            with (
                patch("patchright.sync_api.sync_playwright") as sync_playwright,
                patch.object(solver, "_ensure_browser_installed"),
                patch.object(
                    solver, "_expected_browser_version", return_value="149.0.7827.201"
                ),
                patch.object(solver, "_browser_executable", return_value="/bin/chrome"),
            ):
                sync_playwright.return_value.start.side_effect = start
                solver._ensure_browser()
        finally:
            solver.close()
        assert len(seen) == 1 and _DRIVER_PRELOAD in seen[0]


class TestHardenedDriverEnv:
    """The driver preload that leaves shared workers to wafer."""

    def test_sets_node_options_for_the_block_only(self, monkeypatch):
        monkeypatch.delenv("NODE_OPTIONS", raising=False)
        with hardened_driver_env():
            assert os.environ["NODE_OPTIONS"] == f'--require "{_DRIVER_PRELOAD}"'
        assert "NODE_OPTIONS" not in os.environ

    def test_keeps_the_callers_node_options(self, monkeypatch):
        monkeypatch.setenv("NODE_OPTIONS", "--max-old-space-size=4096")
        with hardened_driver_env():
            assert os.environ["NODE_OPTIONS"] == (
                f'--max-old-space-size=4096 --require "{_DRIVER_PRELOAD}"'
            )
        assert os.environ["NODE_OPTIONS"] == "--max-old-space-size=4096"

    def test_restored_when_the_start_fails(self, monkeypatch):
        monkeypatch.delenv("NODE_OPTIONS", raising=False)
        with pytest.raises(RuntimeError), hardened_driver_env():
            raise RuntimeError("driver failed")
        assert "NODE_OPTIONS" not in os.environ

    def test_the_preload_is_shipped_in_the_package(self):
        assert os.path.isfile(_DRIVER_PRELOAD)

    def test_names_the_override_file_for_the_block_only(self, monkeypatch):
        from wafer.browser._solver import _ua_params_file

        monkeypatch.delenv("WAFER_UA_PARAMS", raising=False)
        with hardened_driver_env():
            assert os.environ["WAFER_UA_PARAMS"] == _ua_params_file()
        assert "WAFER_UA_PARAMS" not in os.environ

    def test_published_overrides_are_keyed_by_browser_user_agent(self, monkeypatch):
        from wafer.browser import _solver

        monkeypatch.setattr(_solver, "_UA_TABLE", {})
        params = {"userAgent": "UA", "userAgentMetadata": {"architecture": "arm"}}
        _solver._publish_ua_override("BROWSER-UA", params)
        _solver._publish_ua_override(None, params)
        _solver._publish_ua_override("OTHER", None)
        with open(_solver._ua_params_file()) as handle:
            assert json.load(handle) == {"BROWSER-UA": params}
        assert oct(os.stat(_solver._ua_params_file()).st_mode & 0o777) == "0o600"

    @staticmethod
    def _driver():
        """The installed driver's node, and JS binding its CRConnection,
        CRSession and ProtocolError, from either layout: one file per module
        (Patchright 1.59) or one bundle (1.64). A layout this cannot read fails
        the test: skipping it hid a preload that patched nothing.
        """
        pytest.importorskip("patchright")
        from patchright._impl._driver import compute_driver_executable

        node, cli = compute_driver_executable()
        lib = os.path.join(os.path.dirname(cli), "lib")
        bundle = os.path.join(lib, "coreBundle.js")
        if os.path.isfile(bundle):
            return node, (
                "require(%s);"
                "const {CRConnection, CRSession, ProtocolError} ="
                " globalThis.__waferClasses;"
            ) % json.dumps(bundle)
        server = os.path.join(lib, "server")
        return node, (
            "const {CRConnection, CRSession} = require(%s);"
            "const {ProtocolError} = require(%s);"
        ) % (
            json.dumps(os.path.join(server, "chromium", "crConnection.js")),
            json.dumps(os.path.join(server, "protocolError.js")),
        )

    def test_the_installed_driver_is_patched(self):
        # Runs the driver's own node and its real classes, so a Patchright
        # upgrade that moves or renames what the preload patches fails here
        # instead of silently restoring the race.
        node, load = self._driver()
        script = load + (
            "const sent = [];"
            "const c = Object.create(CRConnection.prototype);"
            "c._lastId = 0; c._protocolLogger = () => {};"
            "c._transport = {send: m => sent.push(m)};"
            "c._rawSend('', 'Target.setAutoAttach',"
            " {autoAttach: true, waitForDebuggerOnStart: true, flatten: true});"
            "c._rawSend('S1', 'Target.setAutoAttach',"
            " {autoAttach: true, waitForDebuggerOnStart: true, flatten: true});"
            "process.stdout.write(JSON.stringify(sent));"
        )
        result = subprocess.run(
            [node, "--require", _DRIVER_PRELOAD, "-e", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stderr
        root, page = json.loads(result.stdout)
        assert root["params"]["filter"] == [
            {"type": "shared_worker", "exclude": True},
            {"type": "browser", "exclude": True},
            {"type": "tab", "exclude": True},
            {},
        ]
        assert root["params"]["waitForDebuggerOnStart"] is True
        # Page sessions keep Playwright's own auto-attach untouched.
        assert "filter" not in page["params"]

    @pytest.mark.parametrize(
        ("platform", "expected"),
        [("darwin", "A,B,MacAppCodeSignClone"), ("linux", "A,B")],
    )
    def test_chrome_makes_no_code_sign_clone_on_macos(self, platform, expected):
        assert self._started_with(
            platform, "--first", "--disable-features=A,B", "--last"
        ) == ["--first", f"--disable-features={expected}", "--last"]

    @pytest.mark.parametrize(
        ("platform", "opens", "added"),
        [
            ("darwin", "--no-startup-window", ["-ApplePersistence", "about:blank"]),
            # A persistent context, whose Chrome would open a page more.
            ("darwin", "about:blank", []),
            ("linux", "--no-startup-window", []),
        ],
    )
    def test_macos_saves_no_windows_of_chromes(self, platform, opens, added):
        """It asked Chrome for its Dock menu to do so, which crashed in it."""
        assert self._started_with(platform, "--first", opens) == [
            "--first", opens, *added
        ]

    def _started_with(self, platform, *arguments):
        """The arguments the driver starts a browser with, given *arguments*."""
        node, _ = self._driver()
        script = (
            f"Object.defineProperty(process, 'platform', {{value: '{platform}'}});"
            "require('child_process').spawn(process.execPath,"
            " ['-e', 'console.log(process.argv.slice(1).join(\" \"))', '--',"
            f" ...{json.dumps(arguments)}], {{stdio: 'inherit'}});"
        )
        result = subprocess.run(
            [node, "--require", _DRIVER_PRELOAD, "-e", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout.split()

    def test_a_chrome_that_does_not_end_when_asked_is_ended(self):
        """The next solve waited for it, up to 30 s. One that has a profile to
        save gets the time it needs."""
        node, _ = self._driver()
        script = (
            "const start = (...args) => require('child_process').spawn("
            " process.execPath, ['-e', 'setTimeout(() => {}, 20000)', '--', ...args],"
            " {detached: true, stdio: ['ignore', 'pipe', 'pipe', 'pipe', 'pipe']});"
            "const [saves, throwaway] = [start(), start('--no-startup-window')];"
            "for (const chrome of [saves, throwaway]) {"
            " for (const pipe of chrome.stdio.slice(3)) pipe.on('error', () => {});"
            " chrome.stdio[3].write("
            " JSON.stringify({method: 'Browser.close', id: 1, params: {}})); }"
            "throwaway.once('close', (code, signal) => {"
            " process.stdout.write(`${signal} ${saves.signalCode}`);"
            " saves.kill(); });"
        )
        result = subprocess.run(
            [node, "--require", _DRIVER_PRELOAD, "-e", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.stdout == "SIGKILL null", result.stderr

    @pytest.mark.parametrize("call,end", [
        ("browser.new_context().new_page()", "process.exit(0)"),
        (
            "browser.new_browser_cdp_session().send('Browser.getVersion')",
            "process.exit(0)",
        ),
        # The answer comes after all, which ended older drivers.
        (
            "browser.new_browser_cdp_session().send('Browser.getVersion')",
            "crash(sessionId); return send({id, result: {}, sessionId});",
        ),
        # A tab that dies at once, whose window Chrome still tells.
        (
            "browser.new_context().new_page()",
            "if (method === 'Page.enable') crash(sessionId);"
            " if (!method.startsWith('Browser.')) continue;",
        ),
        # One that is set up, with its first document still to come.
        (
            "browser.new_context().new_page()",
            "if (method === 'Runtime.runIfWaitingForDebugger')"
            " setTimeout(crash, 50, sessionId);",
        ),
    ])
    def test_a_call_that_is_never_answered_fails(self, tmp_path, call, end):
        """Chrome, or the tab, did not live to answer. These waited for good, and
        the solve that made them with them, to its own timeout. wafer reads pages
        through CDP sessions."""
        node, _ = self._driver()
        stand_in = tmp_path / "chrome.js"
        stand_in.write_text(
            """
            const fs = require('fs');
            const send = (m) => fs.writeSync(4, JSON.stringify(m) + '\\0');
            const crash = (sessionId) =>
              send({method: 'Inspector.targetCrashed', params: {}, sessionId});
            const answers = {
              'Browser.getVersion': {product: 'Chrome/158.0.0.0', userAgent: 'x'},
              'Target.attachToBrowserTarget': {sessionId: 'B'},
              'Target.createBrowserContext': {browserContextId: 'C'},
              'Target.createTarget': {targetId: 'T'},
              'Page.getFrameTree': {frameTree: {frame: {
                id: 'T', loaderId: 'L', url: ':', mimeType: 'text/html'}}},
              'DOM.getDocument': {root: {nodeId: 1, backendNodeId: 1}},
              'DOM.querySelectorAll': {nodeIds: []},
              'Page.createIsolatedWorld': {executionContextId: 2},
              'DOM.resolveNode': {object: {type: 'object', objectId: '1.1.1'}},
            };
            let read = '';
            fs.createReadStream(null, {fd: 3}).on('data', (chunk) => {
              read += chunk;
              const messages = read.split('\\0');
              read = messages.pop();
              for (const {id, method, sessionId} of messages.map(JSON.parse)) {
                if (sessionId) { END }  // the page's or the session's first
                if (method === 'Target.createTarget') {
                  send({method: 'Target.attachedToTarget', params: {
                    sessionId: 'S', waitingForDebugger: true, targetInfo: {
                      targetId: 'T', type: 'page', title: '', url: 'about:blank',
                      attached: true, browserContextId: 'C'}}});
                }
                if (method === 'Target.closeTarget') {
                  send({method: 'Target.detachedFromTarget', params: {
                    sessionId: 'S', targetId: 'T'}});
                }
                send({id, result: answers[method] || {}, sessionId});
              }
            });
            """.replace("END", end)
        )
        chrome = tmp_path / "chrome"
        chrome.write_text(f'#!/bin/sh\nexec "{node}" "{stand_in}"\n')
        chrome.chmod(0o755)
        script = f"""if True:
            from patchright.sync_api import sync_playwright
            from wafer.browser import hardened_driver_env

            with hardened_driver_env():
                playwright = sync_playwright().start()
            browser = playwright.chromium.launch(executable_path={str(chrome)!r})
            try:
                {call}
            except Exception:
                print("failed")
            playwright.stop()
        """
        result = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=30
        )
        assert result.stdout == "failed\n", result.stderr
        assert "Node.js v" not in result.stderr  # as the driver's last words

    def test_an_orphaned_protocol_error_does_not_end_the_driver(self):
        # Patchright never awaits an element adoption it starts; when the page
        # navigated, its DOM.describeNode rejection killed the driver and every
        # later call hung to its timeout (fetchaller, Alibaba, 2026-10-08).
        node, load = self._driver()
        script = load + (
            "Promise.reject(new ProtocolError('error', 'DOM.describeNode',"
            " undefined));"
            "setTimeout(() => process.stdout.write('alive'), 100);"
        )
        result = subprocess.run(
            [node, "--require", _DRIVER_PRELOAD, "-e", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout == "alive"

    def test_any_other_unhandled_rejection_still_ends_the_driver(self):
        node, _ = self._driver()
        script = (
            "Promise.reject(new Error('a real driver bug'));"
            "setTimeout(() => process.stdout.write('alive'), 100);"
        )
        result = subprocess.run(
            [node, "--require", _DRIVER_PRELOAD, "-e", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode != 0
        assert "a real driver bug" in result.stderr
        assert result.stdout == ""

    def test_the_installed_driver_gives_new_pages_wafers_override(self, tmp_path):
        # A popup's first document ran with empty high-entropy hints: the
        # driver resumes it before wafer can reach it. Its page session now
        # gets wafer's published override right before that resume.
        node, load = self._driver()
        override = {"userAgent": "UA", "userAgentMetadata": {"architecture": "arm"}}
        table = tmp_path / "ua.json"
        table.write_text(json.dumps({"BROWSER-UA": override}))
        script = load + (
            "const sent = [];"
            "const conn = {_lastId: 0, _closed: false, _sessions: new Map(),"
            " _rawSend(sid, method, params) { sent.push([sid, method, params]);"
            " return ++this._lastId; }};"
            "function session(id) { const s = Object.create(CRSession.prototype);"
            " s._connection = conn; s._sessionId = id; s._callbacks = new Map();"
            " s._crashed = false; s._closed = false; return s; }"
            "const root = session('');"
            "const version = root.send('Browser.getVersion');"
            "root._onMessage({id: 1, result: {userAgent: 'BROWSER-UA'}});"
            "version.then(async () => {"
            " const page = session('P');"
            " page.send('Page.enable'); page.send('Runtime.runIfWaitingForDebugger');"
            " const own = session('C');"
            " own.send('Page.enable');"
            " own.send('Emulation.setUserAgentOverride', {userAgent: 'CTX'});"
            " own.send('Runtime.runIfWaitingForDebugger');"
            " const worker = session('W');"
            " worker.send('Runtime.runIfWaitingForDebugger');"
            " process.stdout.write(JSON.stringify(sent));"
            "});"
        )
        env = dict(os.environ, WAFER_UA_PARAMS=str(table))
        result = subprocess.run(
            [node, "--require", _DRIVER_PRELOAD, "-e", script],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        assert result.returncode == 0, result.stderr
        by_session = {}
        for sid, method, params in json.loads(result.stdout):
            by_session.setdefault(sid, []).append((method, params))
        assert by_session["P"] == [
            ("Page.enable", None),
            ("Emulation.setUserAgentOverride", override),
            ("Runtime.runIfWaitingForDebugger", None),
        ]
        # A context's own user agent, and a worker, are left as they were.
        assert [m for m, _ in by_session["C"]] == [
            "Page.enable",
            "Emulation.setUserAgentOverride",
            "Runtime.runIfWaitingForDebugger",
        ]
        assert by_session["C"][1][1] == {"userAgent": "CTX"}
        assert by_session["W"] == [("Runtime.runIfWaitingForDebugger", None)]

    def test_input_chrome_never_answers_does_not_hang_the_driver(self):
        # A mouseMoved in flight when its frame was torn down was never
        # answered, and Playwright waited for it forever: mouser.com's
        # DataDome solve sat in mouse.move to its timeout (2026-11-04). Input
        # is now taken as given after a bound; anything else still waits.
        node, load = self._driver()
        script = load + (
            "const conn = {_lastId: 0, _closed: false, _sessions: new Map(),"
            " _rawSend() { return ++this._lastId; }};"
            "const s = Object.create(CRSession.prototype);"
            "Object.assign(s, {_connection: conn, _sessionId: 'P',"
            " _callbacks: new Map(), _crashed: false, _closed: false});"
            "const keepAlive = setTimeout(() => {}, 30000);"
            "const t0 = Date.now();"
            "const settle = (p) => p.then((r) => ['ok', r, Date.now() - t0],"
            " (e) => ['error', String(e.message), Date.now() - t0]);"
            "const move = {type: 'mouseMoved'};"
            "const lost = settle(s.send('Input.dispatchMouseEvent', move));"
            "const answered = settle(s.send('Input.dispatchMouseEvent', move));"
            "const refused = settle("
            " s.send('Input.dispatchKeyEvent', {type: 'keyDown'}));"
            "let other = 'pending';"
            "s.send('Runtime.evaluate', {expression: '1'})"
            " .then(() => { other = 'settled'; });"
            "s._onMessage({id: 2, result: {chrome: true}});"
            "s._onMessage({id: 3, error: {message: 'No target'}});"
            "Promise.all([lost, answered, refused]).then((out) => {"
            " setTimeout(() => {"
            "  process.stdout.write(JSON.stringify({out, other}));"
            "  clearTimeout(keepAlive);"
            " }, 200);"
            "});"
        )
        result = subprocess.run(
            [node, "--require", _DRIVER_PRELOAD, "-e", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        lost, answered, refused = report["out"]
        # Never answered: taken as given once the bound passes.
        assert lost[:2] == ["ok", {}]
        assert 2500 <= lost[2] < 10000
        # Chrome's own answer, and its errors, still come through at once.
        assert answered[:2] == ["ok", {"chrome": True}]
        assert answered[2] < 1000
        assert refused[0] == "error" and "No target" in refused[1]
        assert refused[2] < 1000
        # Only input is bounded.
        assert report["other"] == "pending"


class TestRealDisplay:
    """Headless macOS describes the Mac's real display to Chrome natively."""

    def test_parses_appkit_screen_geometry(self):
        from wafer.browser._solver import _MacScreen, _parse_mac_screen

        # This Mac: 1710x1107 points, a 34pt menu bar, a 55pt Dock below.
        output = "[1710, 1107, 0, 55, 1710, 1018, 2, true]"
        assert _parse_mac_screen(output) == _MacScreen(
            1710, 1107, 34, 55, 0, 0, 2, 30
        )

    def test_a_dock_on_the_side_and_an_srgb_display(self):
        from wafer.browser._solver import _parse_mac_screen

        screen = _parse_mac_screen("[1440, 900, 64, 0, 1376, 875, 1, false]")
        assert (screen.left, screen.right, screen.top, screen.bottom) == (64, 0, 25, 0)
        assert screen.color_depth == 24 and screen.scale == 1

    def test_garbage_is_rejected(self):
        from wafer.browser._solver import _parse_mac_screen

        assert _parse_mac_screen("") is None
        assert _parse_mac_screen("[0, 0, 0, 0, 0, 0, 2, true]") is None
        assert _parse_mac_screen("[1440, 900, 0, 0, 1500, 900, 2, true]") is None

    def test_screen_info_is_in_device_pixels(self):
        from wafer.browser._solver import _MacScreen, _screen_info_switch

        switch = _screen_info_switch(_MacScreen(1710, 1107, 34, 55, 0, 0, 2, 30))
        assert switch == (
            "--screen-info={0,0 3420x2214 colorDepth=30 workAreaTop=68 "
            "workAreaBottom=110 workAreaLeft=0 workAreaRight=0}"
        )

    def test_default_window_is_the_largest_that_fits(self):
        from wafer.browser._solver import (
            _default_viewport,
            _fitting_viewports,
            _MacScreen,
        )

        screen = _MacScreen(1710, 1107, 34, 55, 0, 0, 2, 30)
        fitting = _fitting_viewports(screen)
        assert (1920, 1080) not in fitting
        assert all(h + 87 <= 1018 and w <= 1710 for w, h in fitting)
        assert _default_viewport(screen) == (1536, 864)

    @pytest.mark.parametrize("display,scale,screen_info,wide_color", [
        ((1710, 1107, 34, 55, 0, 0, 2, 30), 2, "0,0 3420x2214 colorDepth=30", True),
        # A Mac mini on a 1080p monitor, where headed Chrome reports 8-bit sRGB.
        ((1920, 1080, 31, 90, 0, 0, 1, 24), 1, "0,0 1920x1080 colorDepth=24", False),
    ])
    def test_launch_flags_on_a_mac(
        self, display, scale, screen_info, wide_color, monkeypatch
    ):
        from wafer.browser import _solver
        from wafer.browser._solver import _MacScreen

        monkeypatch.setattr(_solver.sys, "platform", "darwin")
        monkeypatch.setattr(_solver, "_host_screen", lambda: _MacScreen(*display))
        config = hardened_launch_config(headless=True, viewport=(1440, 900))
        args = config.args
        assert f"--force-device-scale-factor={scale}" in args
        assert "--window-size=1440,987" in args
        assert any(a.startswith("--screen-info={" + screen_info) for a in args)
        assert ("--force-color-profile=scrgb-linear" in args) is wide_color
        for script in (*config.init_scripts, *_solver._page_scripts(True, (1440, 900))):
            assert f"'colorDepth', {display[-1]});" in script

    def test_headed_and_other_platforms_get_none_of_it(self):
        for config in (
            hardened_launch_config(headless=False, platform="darwin"),
            hardened_launch_config(headless=True, platform="linux"),
        ):
            assert not any(
                a.startswith(("--screen-info", "--window-size")) for a in config.args
            )

    def test_an_unreadable_display_falls_back(self, monkeypatch):
        from wafer.browser import _solver

        monkeypatch.setattr(_solver, "_HOST_SCREEN", [])
        def fail(*args, **kwargs):
            raise OSError("no osascript")

        monkeypatch.setattr(_solver.subprocess, "run", fail)
        assert _solver._host_screen() == _solver._DEFAULT_MAC_SCREEN

    def test_headless_mac_contexts_use_the_native_window(self, monkeypatch):
        from wafer.browser import _solver

        monkeypatch.setattr(_solver.sys, "platform", "darwin")
        solver = BrowserSolver(headless=True)
        solver._browser = MagicMock()
        try:
            solver._create_context()
            kwargs = solver._browser.new_context.call_args.kwargs
            assert kwargs == {"no_viewport": True}
        finally:
            solver._browser = None
            solver.close()

    def test_one_window_size_per_solver(self, monkeypatch):
        from wafer.browser import _solver
        from wafer.browser._solver import _MacScreen

        monkeypatch.setattr(_solver.sys, "platform", "darwin")
        monkeypatch.setattr(
            _solver, "_host_screen", lambda: _MacScreen(1710, 1107, 34, 55, 0, 0, 2, 30)
        )
        solver = BrowserSolver(headless=True)
        try:
            first = solver._solver_viewport()
            assert all(solver._solver_viewport() == first for _ in range(10))
            assert first in _solver._fitting_viewports(_solver._host_screen())
        finally:
            solver.close()


class TestClockIsUtc:
    @pytest.mark.parametrize(
        "tz, utc",
        [
            ("UTC", True),
            (":UTC", True),
            ("Etc/UTC", True),
            ("", True),
            ("America/Toronto", False),
            ("Europe/London", False),
        ],
    )
    def test_tz_variable_decides(self, tz, utc, monkeypatch):
        from wafer.browser._solver import _clock_is_utc

        monkeypatch.setenv("TZ", tz)
        assert _clock_is_utc() is utc


class TestDriverLoss:
    """A dead driver wedges its worker; the solver says so and stops queuing.

    fetchaller, 2026-10-08: the driver exited mid-solve, and attempts 2 and 3
    and a render each waited out a full timeout behind the stuck worker.
    """

    @staticmethod
    def _solver_with_driver(returncode):
        solver = BrowserSolver()
        process = MagicMock()
        process.returncode = returncode
        solver._playwright = MagicMock()
        solver._playwright._impl_obj._connection._transport._proc = process
        return solver, process

    def test_a_dead_driver_is_reported_once_and_not_signalled(self, caplog):
        solver, process = self._solver_with_driver(1)
        busy = MagicMock()
        busy.done.return_value = False
        try:
            with caplog.at_level("ERROR", logger="wafer"):
                solver._recover_timed_out_worker(busy)
                solver._recover_timed_out_worker(busy)
            errors = [r for r in caplog.records if "driver exited" in r.message]
            assert len(errors) == 1
            assert solver._driver_lost is True
            process.terminate.assert_not_called()
        finally:
            solver._playwright = None
            solver.close()

    def test_a_live_driver_is_still_interrupted(self):
        solver, process = self._solver_with_driver(None)
        busy = MagicMock()
        busy.done.return_value = False
        try:
            solver._recover_timed_out_worker(busy)
            assert solver._driver_lost is False
            process.terminate.assert_called_once()
        finally:
            solver._playwright = None
            solver.close()

    @staticmethod
    def _relaunch(solver):
        """Run _ensure_browser with a fresh driver; return (start, launch) mocks."""
        playwright = MagicMock()
        playwright.chromium.launch.return_value = _browser_reporting(_RAW_UA)
        with (
            patch("patchright.sync_api.sync_playwright") as sync_playwright,
            patch.object(solver, "_ensure_browser_installed"),
            patch.object(
                solver, "_expected_browser_version", return_value="149.0.7827.201"
            ),
            patch.object(solver, "_browser_executable", return_value="/bin/chrome"),
        ):
            sync_playwright.return_value.start.return_value = playwright
            solver._ensure_browser()
        return sync_playwright.return_value.start, playwright.chromium.launch

    def test_an_interrupted_browser_is_relaunched_though_it_reports_connected(self):
        # fetchaller, 2026-11-04: a Kasada signed call cut off in its SDK wait
        # left is_connected() True (the disconnect was never pumped), and the
        # next solve failed at once with TargetClosedError.
        solver, process = self._solver_with_driver(None)
        stale_driver = solver._playwright
        stale = MagicMock()
        stale.is_connected.return_value = True
        solver._browser = stale
        solver._last_used = time.monotonic()
        busy = MagicMock()
        busy.done.return_value = False
        try:
            solver._recover_timed_out_worker(busy)
            process.terminate.assert_called_once()
            start, launch = self._relaunch(solver)
            stale.close.assert_called_once()
            stale_driver.stop.assert_called_once()
            start.assert_called_once()
            launch.assert_called_once()
            assert solver._browser is launch.return_value
            assert solver._browser_interrupted is False
        finally:
            solver._browser = None
            solver._playwright = None
            solver.close()

    def test_a_connected_browser_is_reused_when_nothing_was_interrupted(self):
        solver, _process = self._solver_with_driver(None)
        browser = MagicMock()
        browser.is_connected.return_value = True
        solver._browser = browser
        solver._last_used = time.monotonic()
        try:
            start, launch = self._relaunch(solver)
            start.assert_not_called()
            launch.assert_not_called()
            browser.close.assert_not_called()
            assert solver._browser is browser
        finally:
            solver._browser = None
            solver._playwright = None
            solver.close()

    def test_a_browser_whose_tab_crashed_is_relaunched(self):
        """Chrome runs on then, and after an update that took its files away every
        new tab of it crashes."""
        solver, _process = self._solver_with_driver(None)
        browser, page = MagicMock(), MagicMock()
        browser.is_connected.return_value = True
        solver._browser = browser
        solver._last_used = time.monotonic()
        context = solver._create_context()
        dict(call.args for call in context.on.call_args_list)["page"](page)
        dict(call.args for call in page.on.call_args_list)["crash"](page)
        try:
            _start, launch = self._relaunch(solver)
            launch.assert_called_once()
            assert solver._browser is launch.return_value
            launch.return_value.is_connected.return_value = True
            assert solver._lost_browser() is False
        finally:
            solver._browser = None
            solver._playwright = None
            solver.close()

    def test_a_failed_interrupt_does_not_condemn_the_browser(self):
        solver, _process = self._solver_with_driver(None)
        busy = MagicMock()
        busy.done.return_value = False
        try:
            with patch.object(
                solver, "_interrupt_playwright_transport", return_value=False
            ):
                solver._recover_timed_out_worker(busy)
            assert solver._browser_interrupted is False
        finally:
            solver._playwright = None
            solver.close()

    def test_an_interrupted_browser_is_not_reported_ready(self):
        from concurrent.futures import Future

        solver, _process = self._solver_with_driver(None)
        browser = MagicMock()
        browser.is_connected.return_value = True
        solver._browser = browser
        busy = Future()
        try:
            solver._recover_timed_out_worker(busy)
            busy.set_result(None)
            assert solver.runtime_ready is False
        finally:
            solver._browser = None
            solver._playwright = None
            solver.close()

    def test_an_operation_finishing_during_recovery_leaves_it_unready(self):
        # The readiness callback runs the moment the operation finishes; if
        # that is before the browser is flagged, it saw a connected browser
        # and marked the solver ready just before the interrupt closed it.
        from concurrent.futures import Future

        solver, _process = self._solver_with_driver(None)
        browser = MagicMock()
        browser.is_connected.return_value = True
        solver._browser = browser
        busy = Future()
        mark = solver._mark_worker_recovering

        def mark_then_finish(future):
            mark(future)
            future.set_result(None)

        try:
            with patch.object(
                solver, "_mark_worker_recovering", side_effect=mark_then_finish
            ):
                solver._recover_timed_out_worker(busy)
            assert solver.runtime_ready is False
            assert solver._browser_interrupted is True
        finally:
            solver._browser = None
            solver._playwright = None
            solver.close()

    def test_new_work_is_refused_once_the_driver_is_lost(self):
        import asyncio

        solver = BrowserSolver()
        solver._driver_lost = True
        try:
            with patch.object(solver, "_submit_on_worker") as submit:
                assert solver.solve("https://example.com/", "cloudflare") is None
                assert solver.render("https://example.com/") is None
                assert (
                    solver.intercept_iframe("https://example.com/", "example.com")
                    is None
                )
                assert (
                    asyncio.run(solver.asolve("https://example.com/", "cloudflare"))
                    is None
                )
                assert asyncio.run(solver.arender("https://example.com/")) is None
                assert (
                    asyncio.run(
                        solver.aintercept_iframe("https://example.com/", "example.com")
                    )
                    is None
                )
                with pytest.raises(RuntimeError, match="driver exited"):
                    solver.preflight()
            submit.assert_not_called()
        finally:
            solver.close()


_GL_ARGS = {
    "--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader",
    "--disable-gpu-compositing",
}


class TestNoWebGLForDataDome:
    """DataDome answers SwiftShader with its interactive captcha.

    stopandshop.com under Xvfb (2026-12-07): the same unautomated Chrome got
    the page without these flags and the slider with them. Akamai wants them.
    """

    def test_webgl_off_leaves_angle_alone_without_a_gpu(self):
        config = hardened_launch_config(
            headless=False, platform="linux", gpu=False, webgl=False
        )
        assert not _GL_ARGS & set(config.args)
        assert "--use-angle=gl" not in config.args
        assert "--enable-gpu" in config.args

    @pytest.mark.parametrize(
        "platform,gpu", [("linux", True), ("darwin", False), ("win32", False)]
    )
    def test_webgl_off_changes_nothing_elsewhere(self, platform, gpu):
        kwargs = {"headless": False, "platform": platform, "gpu": gpu}
        assert hardened_launch_config(**kwargs, webgl=False) == (
            hardened_launch_config(**kwargs)
        )

    @staticmethod
    def _launches(calls, *, platform="linux", gpu=False):
        """Run _ensure_browser once per ``calls`` entry; the args of each launch."""
        solver = BrowserSolver(headless=False)
        playwright = MagicMock()
        playwright.chromium.launch.side_effect = lambda **_: _browser_reporting(
            "unused"
        )
        with (
            patch("patchright.sync_api.sync_playwright") as sync_playwright,
            patch("wafer.browser._solver.sys.platform", platform),
            patch("wafer.browser._solver._linux_gpu_available", return_value=gpu),
            patch.object(solver, "_ensure_browser_installed"),
            patch.object(
                solver, "_expected_browser_version", return_value="149.0.7827.201"
            ),
            patch.object(solver, "_browser_executable", return_value="/bin/chrome"),
        ):
            sync_playwright.return_value.start.return_value = playwright
            try:
                for webgl in calls:
                    solver._ensure_browser(webgl=webgl)
            finally:
                solver.close()
        return [
            "swiftshader" if _GL_ARGS <= set(call.kwargs["args"]) else "other"
            for call in playwright.chromium.launch.call_args_list
        ]

    def test_relaunches_only_when_the_wanted_mode_changes(self):
        calls = [True, True, False, False, None, True, None]
        assert self._launches(calls) == ["swiftshader", "other", "swiftshader"]

    def test_first_launch_for_datadome_has_no_swiftshader(self):
        assert self._launches([False]) == ["other"]

    @pytest.mark.parametrize("platform,gpu", [("linux", True), ("darwin", False)])
    def test_never_relaunches_where_the_mode_changes_nothing(self, platform, gpu):
        assert len(self._launches([True, False, True], platform=platform, gpu=gpu)) == 1

    @pytest.mark.parametrize(
        "challenge_type,webgl",
        [
            ("datadome", False), ("kasada", False),
            ("akamai", True), ("cloudflare", True), (None, True),
        ],
    )
    def test_solve_asks_for_webgl_unless_the_challenge_refuses_swiftshader(
        self, challenge_type, webgl
    ):
        solver = BrowserSolver()
        try:
            with patch.object(
                solver, "_ensure_browser", side_effect=RuntimeError("stop here")
            ) as ensure:
                solver.solve("https://example.com/", challenge_type, timeout=5)
            assert ensure.call_args.kwargs == {"webgl": webgl}
        finally:
            solver.close()
