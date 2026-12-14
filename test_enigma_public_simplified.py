"""Public student tests for the simplified, text-based Enigma simulator.

All rotor ring settings are fixed at A.  No third-party packages required.

Put this file next to enigma_starter_simplified.py and run:

    python -m unittest -v test_enigma_public_simplified.py

Tests intentionally import the STUDENT STARTER module, not the instructor
solution.  Tests will fail (usually with NotImplementedError) until the
corresponding TODOs in the starter file are completed.

These are development tests, not a complete assessment test suite.  Students
should also write their own tests for error handling and unusual inputs.
"""

import unittest

from enigma_starter_simplified import (
    ALPHABET,
    REFLECTOR_B,
    ROTOR_SPECS,
    EnigmaMachine,
    Plugboard,
    Reflector,
    Rotor,
    make_machine,
)


ROTOR_I = "EKMFLGDQVZNTOWYHXUSPAIBRCJ"


class TestEnigmaPublic(unittest.TestCase):
    """Small, readable tests covering the project's main learning goals."""

    def test_01_plugboard_pairs_are_reciprocal(self):
        """TODO 1: Paired letters swap both ways; other letters stay put."""
        board = Plugboard(("AB", "CD"))
        self.assertEqual(board.swap(0), 1)  
        self.assertEqual(board.swap(1), 0)  
        self.assertEqual(board.swap(2), 3)  
        self.assertEqual(board.swap(3), 2)   
        self.assertEqual(board.swap(4), 4)  
        self.assertEqual(board.pairs, ("AB", "CD"))

    def test_02_rotor_i_at_a_forward_and_backward(self):
        """TODOs 2, 4: Historical wiring at position A (rings fixed at A)."""
        rotor = Rotor("I", ROTOR_I, notch="Q", position="A")
        self.assertEqual(rotor.position, "A")
        self.assertEqual(ALPHABET[rotor.forward(0)], "E")   
        self.assertEqual(ALPHABET[rotor.forward(1)], "K")  
        self.assertEqual(ALPHABET[rotor.backward(4)], "A") 

    def test_03_rotor_position_changes_the_mapping(self):
        """TODOs 2, 4: At position B, Rotor I maps external A to J."""
        rotor = Rotor("I", ROTOR_I, notch="Q", position="B")
        self.assertEqual(ALPHABET[rotor.forward(0)], "J")

    def test_04_rotor_forward_backward_are_inverses(self):
        """TODO 4: Check the inverse property at a few positions."""
        rotor = Rotor("I", ROTOR_I, notch="Q")
        for position in ("A", "D", "Z"):
            rotor.position = position
            for signal in range(26):
                with self.subTest(position=position, letter=ALPHABET[signal]):
                    self.assertEqual(rotor.backward(rotor.forward(signal)), signal)

    def test_05_reflector_b_is_reciprocal(self):
        """TODO 5: Reflector B connects A <-> Y, with no self-mappings."""
        reflector = Reflector(REFLECTOR_B)
        self.assertEqual(ALPHABET[reflector.reflect(0)], "Y")
        self.assertEqual(ALPHABET[reflector.reflect(24)], "A")
        for signal in range(26):
            with self.subTest(letter=ALPHABET[signal]):
                self.assertNotEqual(reflector.reflect(signal), signal)
                self.assertEqual(reflector.reflect(reflector.reflect(signal)), signal)

    def test_06_right_rotor_steps_and_wraps(self):
        """TODOs 3, 7: The right rotor moves before every encrypted letter."""
        machine = make_machine(positions="AAZ")
        machine.encipher_letter("A")
        self.assertEqual(machine.positions, "AAA") 
        machine.encipher_letter("A")
        self.assertEqual(machine.positions, "AAB")

    def test_07_middle_rotor_double_steps(self):
        """TODO 7: Trace the historical ADU -> ADV -> AEW -> BFX sequence."""
        machine = make_machine(positions="ADU")
        for expected in ("ADV", "AEW", "BFX"):
            machine.encipher_letter("A")
            self.assertEqual(machine.positions, expected)

    def test_08_historical_encryption_example(self):
        """TODO 8: Rotors I-II-III, reflector B, AAA, no plugboard pairs."""
        self.assertEqual(make_machine().process_text("AAAAA"), "BDZGO")

    def test_09_decryption_with_fresh_identical_settings(self):
        """TODO 8: The same process decrypts when the machine is reset."""
        options = dict(positions="AAA", pairs=("AB", "CD"))
        plaintext = "HELLO WORLD"
        ciphertext = make_machine(**options).process_text(plaintext)
        recovered = make_machine(**options).process_text(ciphertext)
        self.assertEqual(recovered, "HELLOWORLD")


class TestEnigmaAdditional(unittest.TestCase):

    def test_10_plugboard_validation_and_normalization(self):
        board = Plugboard(("dc", "ba"))
        self.assertEqual(board.pairs, ("AB", "CD"))
        with self.assertRaises(AttributeError):
            board.pairs = ("EF",)
        ten_pairs = ("AB", "CD", "EF", "GH", "IJ", "KL", "MN", "OP", "QR", "ST")
        self.assertEqual(len(Plugboard(ten_pairs).pairs), 10)
        invalid_configs = (
            ("AA",),
            ("AB", "BC"),
            ("AB", "ba"),
            ("A",),
            ("ABC",),
            ("A1",),
            "AB",
            ten_pairs + ("UV",),
        )
        for bad in invalid_configs:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Plugboard(bad)

        for bad_signal in (-1, 26, True, False, "A"):
            with self.subTest(bad_signal=bad_signal):
                with self.assertRaises(ValueError):
                    board.swap(bad_signal)

    def test_11_rotor_validation_and_wraparound(self):
        rotor = Rotor("III", ROTOR_SPECS["III"][0], ROTOR_SPECS["III"][1], "v")
        self.assertEqual(rotor.position, "V")
        self.assertTrue(rotor.at_notch)
        rotor.position = "z"
        self.assertEqual(rotor.position, "Z")
        rotor.advance()
        self.assertEqual(rotor.position, "A")
        self.assertFalse(rotor.at_notch)

        with self.assertRaises(AttributeError):
            rotor.name = "I"
        with self.assertRaises(AttributeError):
            rotor.at_notch = True

        for bad_pos in ("", "AB", "1", "?", 0, None):
            with self.subTest(bad_pos=bad_pos):
                with self.assertRaises(ValueError):
                    rotor.position = bad_pos

    def test_12_reflector_validation_rejects_invalid_wiring(self):
        with self.assertRaises(ValueError):
            Reflector(ALPHABET)
        with self.assertRaises(ValueError):
            Reflector("BCA" + ALPHABET[3:])
        with self.assertRaises(ValueError):
            Reflector("A" * 26)

        reflector = Reflector(REFLECTOR_B)
        for bad_signal in (-1, 26, False, "0"):
            with self.subTest(bad_signal=bad_signal):
                with self.assertRaises(ValueError):
                    reflector.reflect(bad_signal)

    def test_13_machine_atomic_set_positions_and_duplicate_rotors(self):
        r1_a = Rotor("I", *ROTOR_SPECS["I"])
        r1_b = Rotor("I", *ROTOR_SPECS["I"])
        r2 = Rotor("II", *ROTOR_SPECS["II"])
        with self.assertRaises(ValueError):
            EnigmaMachine(r1_a, r1_b, r2, Reflector(REFLECTOR_B), Plugboard())

        machine = make_machine(positions="ADU")
        with self.assertRaises(AttributeError):
            machine.positions = "AAA"

        for bad_positions in ("A?A", "AB", "ABCD", 123):
            with self.subTest(bad_positions=bad_positions):
                with self.assertRaises(ValueError):
                    machine.set_positions(bad_positions)
                self.assertEqual(machine.positions, "ADU")

    def test_14_nonletters_ignored_without_stepping_and_state_preserved(self):
        machine = make_machine(positions="AAA")
        self.assertEqual(machine.process_text("123 !?.,"), "")
        self.assertEqual(machine.positions, "AAA")

        with self.assertRaises(ValueError):
            machine.encipher_letter("?")
        self.assertEqual(machine.positions, "AAA")

        part1 = machine.process_text("HE!!0 ")
        self.assertEqual(machine.positions, "AAC")
        part2 = machine.process_text("LLO")
        self.assertEqual(part1 + part2, make_machine(positions="AAA").process_text("HELLO"))

    def test_15_no_self_encryption_and_round_trip_across_double_step(self):
        plaintext = "WEATHER REPORT ZERO SIX THREE ZERO NO RAIN EXPECTED"
        settings = dict(
            positions="ADU",
            pairs=("AB", "CD", "EF", "GH", "IJ"),
            order=("III", "I", "II"),
        )
        sender = make_machine(**settings)
        ciphertext = sender.process_text(plaintext)
        stripped = "".join(ch for ch in plaintext if ch in ALPHABET)

        self.assertEqual(len(ciphertext), len(stripped))
        for plain_ch, cipher_ch in zip(stripped, ciphertext):
            self.assertNotEqual(plain_ch, cipher_ch)

        receiver = make_machine(**settings)
        self.assertEqual(receiver.process_text(ciphertext), stripped)


if __name__ == "__main__":
    unittest.main()