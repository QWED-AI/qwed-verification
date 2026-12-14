"""#651: a console that cannot write the status emoji must not break a call."""

import io
import logging
import sys

import qwed_sdk.qwed_local as local


class StrictConsole(io.StringIO):
    """A stream like a redirected Windows console: cp1252, no replace."""

    encoding = "cp1252"

    def write(self, text: str) -> int:
        text.encode(self.encoding)
        return super().write(text)


def test_verify_logic_returns_when_the_console_cannot_print_emoji(monkeypatch):
    console = StrictConsole()
    monkeypatch.setattr(sys, "stdout", console)
    monkeypatch.setattr(local, "HAS_COLOR", True)
    monkeypatch.delenv("QWED_QUIET", raising=False)

    client = local.QWEDLocal(provider="openai", api_key="test", model="m", cache=False)
    client._call_llm = lambda prompt, system=None: "TRUE"

    result = client.verify_logic("Is x > 1 when x = 2?")

    assert result is not None
    # The status line is written, with "?" where the emoji cannot go: without
    # that this test could pass while verify_logic returned before printing.
    assert "?" in console.getvalue()
    assert "🔬" not in console.getvalue()


def test_verify_logic_returns_when_the_console_is_a_closed_pipe(monkeypatch):
    class ClosedPipe(io.StringIO):
        encoding = "utf-8"

        def write(self, text: str) -> int:
            raise BrokenPipeError("closed")

    monkeypatch.setattr(sys, "stdout", ClosedPipe())
    monkeypatch.setattr(local, "HAS_COLOR", True)
    monkeypatch.delenv("QWED_QUIET", raising=False)

    client = local.QWEDLocal(provider="openai", api_key="test", model="m", cache=False)
    client._call_llm = lambda prompt, system=None: "TRUE"

    assert client.verify_logic("Is x > 1 when x = 2?") is not None


def test_verify_logic_returns_when_the_stream_names_no_encoding(monkeypatch):
    class OddStream(io.StringIO):
        encoding = "not-a-codec"

        def write(self, text: str) -> int:
            raise UnicodeEncodeError("utf-8", text, 0, 1, "boom")

    monkeypatch.setattr(sys, "stdout", OddStream())
    monkeypatch.setattr(local, "HAS_COLOR", True)
    monkeypatch.delenv("QWED_QUIET", raising=False)

    client = local.QWEDLocal(provider="openai", api_key="test", model="m", cache=False)
    client._call_llm = lambda prompt, system=None: "TRUE"

    assert client.verify_logic("Is x > 1 when x = 2?") is not None


class RaisingHandler(logging.Handler):
    """A log handler whose stream is gone: every record raises."""

    def emit(self, record: logging.LogRecord) -> None:
        raise FileNotFoundError("the log folder is gone")


def test_verify_logic_returns_when_the_log_handler_raises(monkeypatch):
    console = StrictConsole()
    monkeypatch.setattr(sys, "stdout", console)
    monkeypatch.setattr(local, "HAS_COLOR", True)
    monkeypatch.delenv("QWED_QUIET", raising=False)

    module_logger = logging.getLogger(local.__name__)
    handler = RaisingHandler()
    module_logger.addHandler(handler)
    previous_level = module_logger.level
    module_logger.setLevel(logging.DEBUG)
    try:
        client = local.QWEDLocal(provider="openai", api_key="test", model="m", cache=False)
        client._call_llm = lambda prompt, system=None: "TRUE"

        assert client.verify_logic("Is x > 1 when x = 2?") is not None
    finally:
        module_logger.removeHandler(handler)
        module_logger.setLevel(previous_level)
