import pytest

from card_const import FACTORY_PASSPHRASE_PW3


def test_permanent_uif_cannot_be_lowered_or_deleted(card):
    assert card.verify(3, FACTORY_PASSPHRASE_PW3)
    for tag in (0xD6, 0xD7, 0xD8):
        card.cmd_put_data(0x00, tag, b"\x02\x20")

        with pytest.raises(ValueError, match="^6985$"):
            card.cmd_put_data(0x00, tag, b"\x00\x20")
        with pytest.raises(ValueError, match="^6985$"):
            card.cmd_put_data(0x00, tag, b"")

        assert card.cmd_get_data(0x00, tag) == b"\x02\x20"
