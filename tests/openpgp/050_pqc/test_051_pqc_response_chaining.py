import pytest

from openpgp_card import OpenPGP_Card


class ChunkedResponseReader:
    def __init__(self, responses=None):
        self.responses = responses or [b"first-chunk\x61\x04", b"tail\x90\x00"]
        self.calls = 0

    def send_cmd(self, command):
        if not self.responses:
            raise AssertionError("unexpected APDU")
        if self.calls > 0:
            assert command[1] == 0xC0
        self.calls += 1
        return self.responses.pop(0)


@pytest.mark.parametrize(
    ("method", "arguments"),
    (
        ("cmd_pso", (0x9E, 0x9A, b"digest")),
        ("cmd_internal_authenticate", (b"digest",)),
        ("cmd_get_public_key", (1,)),
    ),
)
def test_response_chaining_keeps_the_initial_body(method, arguments):
    card = OpenPGP_Card.__new__(OpenPGP_Card)
    card._OpenPGP_Card__reader = ChunkedResponseReader()
    card.is_gnuk = False

    assert getattr(card, method)(*arguments) == b"first-chunktail"


@pytest.mark.parametrize(
    ("method", "arguments"),
    (
        ("cmd_pso", (0x9E, 0x9A, b"digest")),
        ("cmd_internal_authenticate", (b"digest",)),
        ("cmd_get_public_key", (1,)),
    ),
)
def test_response_chaining_propagates_get_response_errors(method, arguments):
    card = OpenPGP_Card.__new__(OpenPGP_Card)
    card._OpenPGP_Card__reader = ChunkedResponseReader([b"first-chunk\x61\x04", b"\x6a\x82"])
    card.is_gnuk = False

    with pytest.raises(ValueError, match="6a82"):
        getattr(card, method)(*arguments)


@pytest.mark.parametrize(
    ("method", "arguments"),
    (
        ("cmd_pso", (0x9E, 0x9A, b"digest")),
        ("cmd_internal_authenticate", (b"digest",)),
        ("cmd_get_public_key", (1,)),
    ),
)
@pytest.mark.parametrize("response", [b"", b"\x90"])
def test_response_methods_reject_responses_without_status_word(method, arguments, response):
    card = OpenPGP_Card.__new__(OpenPGP_Card)
    card._OpenPGP_Card__reader = ChunkedResponseReader([response])
    card.is_gnuk = False

    with pytest.raises(ValueError):
        getattr(card, method)(*arguments)
