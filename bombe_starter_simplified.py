"""Phase 2 STUDENT STARTER: simplified, Bombe-inspired Enigma cryptanalysis.

Uses the historical Enigma I rotor wirings and Phase 1's *simplified* model:
all rings fixed at A, three rotors I/II/III, Reflector B, correct double-stepping.

Important historical distinction: this is a SOFTWARE TEACHING MODEL, not an
accurate electrical/emulation model of a Turing-Welchman Bombe. In particular
its full-stepping rotor core and partial plugboard propagation are pedagogical
choices. A returned stop is a HYPOTHESIS, not a proven complete Enigma key.

Complete TODOs 1-7. This depends on your COMPLETED Phase 1 starter module.

Run public tests:
    python -m unittest -v test_bombe_public_simplified.py

Examples in docstrings describe expected results and may fail until TODOs
have been completed. Python 3.10+; standard library only.
"""
from __future__ import annotations

from collections import Counter
from itertools import permutations, product

from enigma_starter_simplified import (
    ALPHABET, ROTOR_SPECS, REFLECTOR_B,
    Plugboard, Rotor, Reflector, make_machine,
)


def normalize(text: str) -> str:
    """Uppercase and keep ASCII A-Z only.

    >>> normalize('Weather report: 06:30!')
    'WEATHERREPORT'
    """
    if not isinstance(text, str):
        raise ValueError('Expected text')
    return ''.join(c for c in text.upper() if c in ALPHABET)


def crib_alignments(ciphertext: str, crib: str) -> list[int]:
    """Return zero-based crib offsets without a same-letter collision.

    >>> crib_alignments('QAXD', 'AB')
    [0, 2]
    >>> crib_alignments('AXYZ', 'A')
    [1, 2, 3]
    """
    ciphertext_norm = normalize(ciphertext)
    crib_norm = normalize(crib)
    if not crib_norm:
        raise ValueError('Crib must contain at least one letter')
    crib_len = len(crib_norm)
    return [
        offset
        for offset in range(len(ciphertext_norm) - crib_len + 1)
        if all(p != c for p, c in zip(crib_norm, ciphertext_norm[offset:offset + crib_len]))
    ]


class CribMenu:
    """A crib aligned against intercepted ciphertext, stored as letter edges.

    Each edge is (absolute_message_index, plaintext_letter, ciphertext_letter).
    The graph links plaintext and ciphertext letters, but edge labels preserve
    message position because each position has a DIFFERENT rotor permutation.

    >>> m = CribMenu('QAZB', 'HI', 1)
    >>> m.edges
    ((1, 'H', 'A'), (2, 'I', 'Z'))
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain letters')
        if not isinstance(offset, int) or offset not in crib_alignments(self._ciphertext, self._crib):
            raise ValueError('Offset out of bounds or self-encryption collision')
        self._offset = offset
        self._edges = tuple((offset+j, p, c)
                            for j, (p, c) in enumerate(zip(self._crib, self._ciphertext[offset:offset+len(self._crib)])))

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def edges(self) -> tuple[tuple[int, str, str], ...]:
        return self._edges

    @property
    def crib(self) -> str:
        return self._crib

    def degrees(self) -> dict[str, int]:
        """Count incident edges; a repeated letter may make a useful test letter."""
        counts: Counter[str] = Counter()
        for _, p, c in self._edges:
            counts[p] += 1
            counts[c] += 1
        return {letter: counts[letter] for letter in sorted(counts)}

    def suggested_test_letter(self) -> str:
        """Choose a frequently occurring letter in the menu (ties alphabetical)."""
        counts = self.degrees()
        return min(counts.items(), key=lambda item: (-item[1], item[0]))[0]


def _validate_positions(positions: str) -> str:
    """Validate and uppercase a three-letter rotor window string."""
    if not isinstance(positions, str) or len(positions) != 3 or any(ch not in ALPHABET for ch in positions.upper()):
        raise ValueError('Positions must be three A-Z letters')
    return positions.upper()


def _validate_letter(letter: str) -> str:
    """Validate and uppercase a single A-Z letter."""
    if not isinstance(letter, str) or len(letter) != 1 or letter.upper() not in ALPHABET:
        raise ValueError('Expected one A-Z letter')
    return letter.upper()


def _core_tables(order: tuple[str, str, str], positions: str, last_index: int) -> list[tuple[int, ...]]:
    """Compute electrical core permutation for *every* absolute message index.

    No plugboard. Rotor stepping occurs once BEFORE each table is sampled.
    It reuses Phase 1's public Rotor interface, not private machine fields.
    """
    if not isinstance(order, (tuple, list)) or len(order) != 3 or len(set(order)) != 3:
        raise ValueError('Order must specify three distinct rotor names')
    for name in order:
        if name not in ROTOR_SPECS:
            raise ValueError(f'Unknown rotor: {name}')
    positions = _validate_positions(positions)
    if isinstance(last_index, bool) or not isinstance(last_index, int) or last_index < 0:
        raise ValueError('last_index must be a non-negative integer')

    left = Rotor(order[0], *ROTOR_SPECS[order[0]], position=positions[0])
    middle = Rotor(order[1], *ROTOR_SPECS[order[1]], position=positions[1])
    right = Rotor(order[2], *ROTOR_SPECS[order[2]], position=positions[2])
    reflector = Reflector(REFLECTOR_B)

    tables: list[tuple[int, ...]] = []
    for _ in range(last_index + 1):
        middle_at_notch = middle.at_notch
        right_at_notch = right.at_notch
        right.advance()
        if right_at_notch or middle_at_notch:
            middle.advance()
        if middle_at_notch:
            left.advance()

        table = []
        for x in range(26):
            sig = right.forward(x)
            sig = middle.forward(sig)
            sig = left.forward(sig)
            sig = reflector.reflect(sig)
            sig = left.backward(sig)
            sig = middle.backward(sig)
            sig = right.backward(sig)
            table.append(sig)
        tables.append(tuple(table))
    return tables


def _assign(mapping: dict[str, str], a: str, b: str) -> bool:
    """Try to extend an involution with a <-> b; raise on contradiction."""
    if mapping.get(a, b) != b or mapping.get(b, a) != a:
        raise ValueError('Contradictory plugboard assignment')
    changed = (a not in mapping or b not in mapping)
    mapping[a] = b
    mapping[b] = a
    return changed


def _pair_count(mapping: dict[str, str]) -> int:
    return sum(a < b for a, b in mapping.items())


class BombeSimulator:
    """Search rotor settings and propagate crib-derived plugboard constraints.

    Core search is exhaustive only when the plugboard is disabled. The
    Bombe-inspired method tests ONE guessed plugboard partner for a letter in
    the menu and propagates deductions; it does NOT search every still-unknown
    plugboard connection. Therefore 'stops' are *partial* hypotheses.
    """
    def __init__(self, ciphertext: str, crib: str):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain at least one letter')

    @property
    def ciphertext(self) -> str:
        return self._ciphertext

    @property
    def crib(self) -> str:
        return self._crib

    def alignments(self) -> list[int]:
        return crib_alignments(self._ciphertext, self._crib)

    def menu(self, offset: int) -> CribMenu:
        return CribMenu(self._ciphertext, self._crib, offset)

    def search_no_plugboard(self, orders=None, offsets=None, positions=None) -> list[tuple[tuple[str, str, str], str, int]]:
        """Exhaustive exact search for a DISABLED plugboard.

        Returns ALL matches as (order, initial windows, crib offset), sorted
        in order of exploration. Candidates can be nonunique for short cribs.

        >>> c = make_machine(positions='ABC').process_text('HELLOWORLD')
        >>> ('I', 'II', 'III'), 'ABC', 0  # doctest: +SKIP
        """
        orders_to_try = list(permutations(ROTOR_SPECS.keys(), 3)) if orders is None else [tuple(o) for o in orders]
        offsets_to_try = self.alignments() if offsets is None else list(offsets)
        positions_to_try = (
            [''.join(p) for p in product(ALPHABET, repeat=3)]
            if positions is None
            else [_validate_positions(p) for p in positions]
        )
        if not offsets_to_try or not orders_to_try or not positions_to_try:
            return []

        crib_len = len(self._crib)
        max_offset = max(offsets_to_try)
        if max_offset < 0 or max_offset + crib_len > len(self._ciphertext):
            valid_offsets = [off for off in offsets_to_try if 0 <= off <= len(self._ciphertext) - crib_len]
            if not valid_offsets:
                return []
            prefix_len = max(valid_offsets) + crib_len
        else:
            prefix_len = max_offset + crib_len

        ciphertext_prefix = self._ciphertext[:prefix_len]
        matches: list[tuple[tuple[str, str, str], str, int]] = []
        for order in orders_to_try:
            for window in positions_to_try:
                decrypted = make_machine(positions=window, order=order).process_text(ciphertext_prefix)
                for offset in offsets_to_try:
                    if 0 <= offset <= len(self._ciphertext) - crib_len:
                        if decrypted[offset:offset + crib_len] == self._crib:
                            matches.append((order, window, offset))
        return matches

    def propagate(self, menu: CribMenu, order: tuple[str, str, str], positions: str,
                  test_letter: str, guessed_partner: str, max_pairs: int = 10) -> dict:
        """Propagate one hypothesis S(test_letter)=guessed_partner across menu edges.

        At index i, S(C_i) = R_i(S(P_i)). A deduced S(x)=y *also* requires
        S(y)=x (reciprocal plugboard). Return partial mapping and checked-edge
        counts; raise ValueError for contradiction or too many pairs.

        An unvisited edge remains UNCHECKED; a success is a *possible* stop,
        not proof that a complete plugboard consistent with the crib exists.
        """
        if not isinstance(menu, CribMenu):
            raise ValueError('Expected a CribMenu')
        if isinstance(max_pairs, bool) or not isinstance(max_pairs, int) or max_pairs < 0:
            raise ValueError('max_pairs must be a non-negative integer')
        test_letter = _validate_letter(test_letter)
        guessed_partner = _validate_letter(guessed_partner)

        last_index = max(idx for idx, _, _ in menu.edges)
        tables = _core_tables(tuple(order), positions, last_index)

        mapping: dict[str, str] = {}
        _assign(mapping, test_letter, guessed_partner)
        if _pair_count(mapping) > max_pairs:
            raise ValueError('Too many plugboard pairs required')

        changed = True
        while changed:
            changed = False
            for idx, p, c in menu.edges:
                table = tables[idx]
                if p in mapping:
                    deduced = ALPHABET[table[ord(mapping[p]) - 65]]
                    if _assign(mapping, c, deduced):
                        changed = True
                if c in mapping:
                    deduced = ALPHABET[table[ord(mapping[c]) - 65]]
                    if _assign(mapping, p, deduced):
                        changed = True
                if _pair_count(mapping) > max_pairs:
                    raise ValueError('Too many plugboard pairs required')

        pairs = tuple(sorted(f'{a}{b}' for a, b in mapping.items() if a < b))
        fixed = tuple(sorted(a for a, b in mapping.items() if a == b))
        checked_edges = sum(1 for _, p, c in menu.edges if p in mapping and c in mapping)
        unresolved_edges = len(menu.edges) - checked_edges
        return {
            'mapping': mapping,
            'pairs': pairs,
            'fixed': fixed,
            'checked_edges': checked_edges,
            'unresolved_edges': unresolved_edges,
        }

    def run_menu(self, menu: CribMenu, order: tuple[str, str, str],
                 positions_to_try, test_letter: str | None = None,
                 partners: str = ALPHABET, max_pairs: int = 10) -> list[dict]:
        """Generate partial Bombe-inspired stops for the supplied rotor candidates.

        Recommended initial exercise: supply 2-5 possible initial windows, NOT
        all 17,576. The optional partner list enables a classroom hypothesis.
        """
        if not isinstance(menu, CribMenu):
            raise ValueError('Expected a CribMenu')
        chosen_letter = _validate_letter(
            menu.suggested_test_letter() if test_letter is None else test_letter
        )
        partner_list = [_validate_letter(ch) for ch in partners]
        windows = [_validate_positions(pos) for pos in positions_to_try]

        stops: list[dict] = []
        for pos in windows:
            for partner in partner_list:
                try:
                    info = self.propagate(
                        menu, tuple(order), pos, chosen_letter, partner, max_pairs=max_pairs
                    )
                except ValueError:
                    continue
                stops.append({
                    'order': tuple(order),
                    'positions': pos,
                    'offset': menu.offset,
                    'test_letter': chosen_letter,
                    'guessed_partner': partner,
                    **info,
                })
        return stops


class CandidateChecker:
    """Verify FULL candidate configurations using the completed Phase 1 Enigma.

    A Bombe stop usually has only PARTIAL plugboard wiring; this checker
    requires a full hypothesized set of pairs before a conclusive crib test.
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self.menu = CribMenu(ciphertext, crib, offset)
        self._ciphertext = normalize(ciphertext)

    def check(self, order: tuple[str, str, str], positions: str, pairs=()) -> dict:
        order_tuple = tuple(order)
        norm_positions = _validate_positions(positions)
        norm_pairs = Plugboard(pairs).pairs
        machine = make_machine(positions=norm_positions, pairs=norm_pairs, order=order_tuple)
        plaintext = machine.process_text(self._ciphertext)
        offset = self.menu.offset
        crib = self.menu.crib
        matches_crib = plaintext[offset:offset + len(crib)] == crib
        return {
            'order': order_tuple,
            'positions': norm_positions,
            'pairs': norm_pairs,
            'offset': offset,
            'matches_crib': matches_crib,
            'plaintext': plaintext,
        }


def main():
    """Run the classroom exercise after completing the TODO methods."""
    ciphertext = 'CLLRHUOGSYSDBJNMEBPBEVSGHYBSB'
    attack = BombeSimulator(ciphertext, 'WETTERVORHERSAGE')
    print('Phase 2 classroom intercept (synthetic data)')
    print('Ciphertext:', ciphertext)
    print('Plausible alignments:', attack.alignments())
    print('Use search_no_plugboard to recover all matching rotor positions.')


if __name__ == '__main__':
    main()
