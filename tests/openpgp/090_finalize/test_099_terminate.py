from card_const import FACTORY_PASSPHRASE_PW3


def test_terminate_reinitializes_openpgp_gate_files(card):
    assert card.verify(3, FACTORY_PASSPHRASE_PW3)
    assert card.cmd_terminate_df()

    card.cmd_select_openpgp()
    assert card.verify(3, FACTORY_PASSPHRASE_PW3)
    assert card.cmd_get_data(0x00, 0xF9) == b"\x81\x01\x00"
