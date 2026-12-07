"""The PerimeterX progress script reads the press-and-hold button's bar.

It runs under the Patchright driver's own node against a stub DOM whose first
``role="button"`` is the accessibility icon, as on www.samsclub.com.
"""

import subprocess

import pytest

from wafer.browser._perimeterx import _PROGRESS_JS

_STUB = """
function element(label, width, height, children) {
  return {
    getAttribute: () => label,
    getBoundingClientRect: () => ({width, height}),
    querySelectorAll: () => children,
  };
}
const holder = element(null, 252, 100, []);
const bar = element(null, 126, 100, []);
bar.parentElement = holder;
const icon = element('Accessible challenge', 400, 400, []);
const button = element('Press & Hold Human Challenge', 252, 100, [bar]);
global.document = {
  querySelector: () => icon,
  querySelectorAll: () => [icon, button],
};
global.getComputedStyle = () => ({position: 'absolute', zIndex: '-1', height: '100px'});
"""


def test_reads_the_button_not_the_icon():
    pytest.importorskip("patchright")
    from patchright._impl._driver import compute_driver_executable

    node, _ = compute_driver_executable()
    result = subprocess.run(
        [node, "-e", _STUB + f"process.stdout.write(String({_PROGRESS_JS}));"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert float(result.stdout) == pytest.approx(0.5)
