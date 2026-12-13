"""Request bodies and query strings written byte for byte as wreq writes them.

A request's ``json=``, ``form=`` and ``query=`` go to wreq as they are, but
the transports that are not wreq (native TLS, Opera Mini) and a browser's
replay of the request have to write them themselves, and a WAF that sees one
request from two writers sees two clients. wreq-python 0.13.1 writes
``json=`` with serde_json (compact, non-ASCII and U+2028 raw, NaN and
infinities as ``null``) and ``form=``/``query=`` with serde_urlencoded
(``true``/``false``, ``*`` kept and ``~`` escaped); both write a float in its
shortest round-trip digits, in plain notation for exponents -5 to 15 and as
``1e+16`` / ``1e-6`` outside them, and an int from -2**63 to 2**64-1 exactly
and any other as a float. What it refuses (a non-str key, an int too large
for a float, a lone surrogate, ``None`` or a list as a parameter, pairs that
are not tuples) raises ``TypeError`` here too. Measured against wreq 0.13.1
on loopback, 2026-12-11, 5000 random floats included.
"""

import json
import math
import operator
from collections.abc import Iterator, Sequence

_I64_MIN = -(2**63)
_U64_MAX = 2**64 - 1
# What form_urlencoded writes as it is; a space is "+", the rest %XX.
_FORM_SAFE = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789*-._"
)


def _integer(value) -> int | None:
    """*value* as wreq's i64/u64 extraction takes it (``__index__``)."""
    try:
        number = operator.index(value)
    except TypeError:
        return None
    return number if _I64_MIN <= number <= _U64_MAX else None


def _real(value) -> float | None:
    """*value* as wreq's f64 extraction takes it (``__float__``, or an int
    a float can hold); never parsed from text."""
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        return None
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _float_text(number: float) -> str:
    """A finite float as serde_json and serde_urlencoded write it."""
    sign = "-" if math.copysign(1.0, number) < 0 else ""
    text = repr(abs(number))
    mantissa, _, exponent = text.partition("e")
    whole, _, fraction = mantissa.partition(".")
    digits = (whole + fraction).lstrip("0")
    if not digits:
        return sign + "0.0"
    scale = int(exponent or 0) - len(fraction)
    stripped = digits.rstrip("0")
    scale += len(digits) - len(stripped)
    # The exponent of the first digit: 1.5e-07 is ("15", -7).
    first = scale + len(stripped) - 1
    if -5 <= first <= 15:
        if first < 0:
            return f"{sign}0.{'0' * (-first - 1)}{stripped}"
        whole = stripped[: first + 1].ljust(first + 1, "0")
        return f"{sign}{whole}.{stripped[first + 1:] or '0'}"
    head = stripped[0] + (f".{stripped[1:]}" if len(stripped) > 1 else "")
    return f"{sign}{head}e{'+' if first >= 0 else '-'}{abs(first)}"


def _utf8(text: str) -> bytes:
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        raise TypeError("a string with a lone surrogate cannot be sent") from None


def _json_string(text: str) -> str:
    # serde_json escapes what Python's encoder escapes with ensure_ascii
    # off: '"', '\\' and the C0 controls (\b \t \n \f \r, else \u00xx).
    _utf8(text)
    return json.dumps(text, ensure_ascii=False)


def _json(value, out: list) -> None:
    if isinstance(value, dict):
        out.append("{")
        for index, (key, item) in enumerate(value.items()):
            if not isinstance(key, str):
                raise TypeError(f"json= keys must be str, not {type(key).__name__}")
            out.append("," if index else "")
            out.append(_json_string(key))
            out.append(":")
            _json(item, out)
        out.append("}")
        return
    if isinstance(value, bool):
        out.append("true" if value else "false")
        return
    number = _integer(value)
    if number is not None:
        out.append(str(number))
        return
    real = _real(value)
    if real is not None:
        out.append(_float_text(real) if math.isfinite(real) else "null")
        return
    if isinstance(value, str):
        out.append(_json_string(value))
        return
    if value is None:
        out.append("null")
        return
    if isinstance(value, Sequence):
        out.append("[")
        for index, item in enumerate(value):
            out.append("," if index else "")
            _json(item, out)
        out.append("]")
        return
    raise TypeError(f"json= cannot send a {type(value).__name__}")


def json_bytes(payload) -> bytes:
    """``json=`` *payload* as wreq writes it."""
    out: list[str] = []
    _json(payload, out)
    return "".join(out).encode("utf-8")


def _param_text(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    number = _integer(value)
    if number is not None:
        return str(number)
    real = _real(value)
    if real is not None:
        if math.isnan(real):
            return "NaN"
        if math.isinf(real):
            return "inf" if real > 0 else "-inf"
        return _float_text(real)
    if isinstance(value, str):
        return value
    raise TypeError(
        f"a form=/query= value must be a bool, int, float or str, "
        f"not {type(value).__name__}"
    )


def _form_quote(text: str) -> str:
    return "".join(
        chr(byte) if byte in _FORM_SAFE else "+" if byte == 0x20 else f"%{byte:02X}"
        for byte in _utf8(text)
    )


def encode_params(params) -> str:
    """``form=`` or ``query=`` *params* (a dict, or a sequence of
    ``(name, value)`` tuples) as wreq writes them."""
    if isinstance(params, dict):
        items = params.items()
    elif isinstance(params, Sequence) and not isinstance(params, str):
        items = params
        if not all(isinstance(pair, tuple) and len(pair) == 2 for pair in items):
            raise TypeError("form=/query= pairs must be (name, value) tuples")
    else:
        raise TypeError(
            f"form=/query= takes a dict or (name, value) tuples, "
            f"not {type(params).__name__}"
        )
    parts = []
    for name, value in items:
        if not isinstance(name, str):
            raise TypeError(
                f"a form=/query= name must be str, not {type(name).__name__}"
            )
        parts.append(f"{_form_quote(name)}={_form_quote(_param_text(value))}")
    return "&".join(parts)


def _raw_body(raw):
    """``body=`` as wreq sends it: a str as UTF-8, bytes and bytearray as
    they are, an iterator (or async iterable) streamed as it yields, so it is
    returned as is; anything else form-encoded when it is a dict or
    ``(name, value)`` tuples of scalars, else as JSON (a memoryview is a list
    of ints), neither with a Content-Type (measured)."""
    if isinstance(raw, str):
        return _utf8(raw)
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    if isinstance(raw, Iterator) or (
        not isinstance(raw, (dict, list, tuple)) and hasattr(raw, "asend")
    ):
        return raw
    try:
        return encode_params(raw).encode("ascii")
    except TypeError:
        pass
    try:
        return json_bytes(raw)
    except TypeError:
        return raw  # wreq streams any other iterable


def request_body(kwargs: dict) -> tuple[object, str | None]:
    """The body and Content-Type wreq sends for a request's ``form=``,
    ``json=`` and ``body=``: bytes, or a stream ``body=`` as it was given.
    Given several, wreq takes the Content-Type of ``form=`` before ``json=``,
    and the body of ``body=`` over ``json=`` over ``form=`` (measured); it
    refuses a bad value in any of them."""
    form, payload, raw = kwargs.get("form"), kwargs.get("json"), kwargs.get("body")
    form_body = None if form is None else encode_params(form).encode("ascii")
    json_body = None if payload is None else json_bytes(payload)
    if form is not None:
        content_type = "application/x-www-form-urlencoded"
    elif payload is not None:
        content_type = "application/json"
    else:
        content_type = None
    if raw is not None:
        return _raw_body(raw), content_type
    if json_body is not None:
        return json_body, content_type
    return form_body, content_type
