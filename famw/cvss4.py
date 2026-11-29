"""CVSS 4.0 scoring.

A CVSS 4.0 score is not a formula over weights like 3.1. The metrics are
grouped into six "equivalence" sets, the combination of sets picks a starting
score from a published table of 270 entries, and the score is then lowered by
how far the vector is from the worst vector in each of its sets.

The table, the worst vectors, the set depths and the method below are those of
the reference calculator published by FIRST
(https://github.com/FIRSTdotorg/cvss-v4-calculator), which carries this
notice. It covers this file only.

    Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
       this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
       notice, this list of conditions and the following disclaimer in the
       documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
    AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
    IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
    ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
    LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
    CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.
"""

from __future__ import annotations

from fractions import Fraction
from itertools import product

# Every metric a vector may carry and the values it may take. The first eleven
# are required. "X" means "not defined".
BASE = {
    "AV": "NALP",
    "AC": "LH",
    "AT": "NP",
    "PR": "NLH",
    "UI": "NPA",
    "VC": "HLN",
    "VI": "HLN",
    "VA": "HLN",
    "SC": "HLN",
    "SI": "HLN",
    "SA": "HLN",
}
OPTIONAL = {
    "E": "XAPU",
    "CR": "XHML",
    "IR": "XHML",
    "AR": "XHML",
    **{"M" + metric: "X" + values for metric, values in BASE.items()},
    "MSI": "XSHLN",
    "MSA": "XSHLN",
    # Supplemental metrics describe the problem and do not change the score.
    "S": "XNP",
    "AU": "XNY",
    "R": "XAUI",
    "V": "XDC",
    "RE": "XLMH",
    "U": ("X", "Clear", "Green", "Amber", "Red"),
}
DEFAULTS = {"E": "A", "CR": "H", "IR": "H", "AR": "H"}

# How far each value is from the worst one, in steps.
STEPS = {
    "AV": {"N": 0, "A": 1, "L": 2, "P": 3},
    "PR": {"N": 0, "L": 1, "H": 2},
    "UI": {"N": 0, "P": 1, "A": 2},
    "AC": {"L": 0, "H": 1},
    "AT": {"N": 0, "P": 1},
    "VC": {"H": 0, "L": 1, "N": 2},
    "VI": {"H": 0, "L": 1, "N": 2},
    "VA": {"H": 0, "L": 1, "N": 2},
    "SC": {"H": 1, "L": 2, "N": 3},
    "SI": {"S": 0, "H": 1, "L": 2, "N": 3},
    "SA": {"S": 0, "H": 1, "L": 2, "N": 3},
    "CR": {"H": 0, "M": 1, "L": 2},
    "IR": {"H": 0, "M": 1, "L": 2},
    "AR": {"H": 0, "M": 1, "L": 2},
}
# Which of those metrics belong to which set. Sets 3 and 6 are scored together.
GROUPS = (("AV", "PR", "UI"), ("AC", "AT"), ("VC", "VI", "VA", "CR", "IR", "AR"), ("SC", "SI", "SA"))

# The worst vectors in each level of each set.
WORST_1 = {
    0: ("AV:N/PR:N/UI:N",),
    1: ("AV:A/PR:N/UI:N", "AV:N/PR:L/UI:N", "AV:N/PR:N/UI:P"),
    2: ("AV:P/PR:N/UI:N", "AV:A/PR:L/UI:P"),
}
WORST_2 = {0: ("AC:L/AT:N",), 1: ("AC:H/AT:N", "AC:L/AT:P")}
WORST_3_6 = {
    (0, 0): ("VC:H/VI:H/VA:H/CR:H/IR:H/AR:H",),
    (0, 1): ("VC:H/VI:H/VA:L/CR:M/IR:M/AR:H", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M"),
    (1, 0): ("VC:L/VI:H/VA:H/CR:H/IR:H/AR:H", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H"),
    (1, 1): (
        "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H",
        "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M",
        "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M",
        "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H",
        "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M",
    ),
    (2, 1): ("VC:L/VI:L/VA:L/CR:H/IR:H/AR:H",),
}
WORST_4 = {0: ("SC:H/SI:S/SA:S",), 1: ("SC:H/SI:H/SA:H",), 2: ("SC:L/SI:L/SA:L",)}

# How many steps deep each level of each set is, plus one.
DEPTH_1 = {0: 1, 1: 4, 2: 5}
DEPTH_2 = {0: 1, 1: 2}
DEPTH_3_6 = {(0, 0): 7, (0, 1): 6, (1, 0): 8, (1, 1): 8, (2, 1): 10}
DEPTH_4 = {0: 6, 1: 5, 2: 4}

# Starting score for each combination of the six set levels.
# fmt: off
TABLE = {
    "000000": 10.0, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
    "000100": 10.0, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3, "000201": 9.0, "000210": 8.9, "000211": 8.0, "000220": 8.1, "000221": 6.8,
    "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9.0, "001021": 8.4,
    "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8.0, "001210": 7.8, "001211": 7.0, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5.0,
    "002201": 6.9, "002211": 5.5, "002221": 2.7, "010000": 9.9, "010001": 9.7, "010010": 9.5,
    "010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9.0,
    "010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
    "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3, "011010": 9.2,
    "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8.0,
    "011111": 7.2, "011120": 7.0, "011121": 5.9, "011200": 8.4, "011201": 7.0, "011210": 7.1,
    "011211": 5.2, "011220": 5.0, "011221": 3.0, "012001": 8.6, "012011": 7.5, "012021": 5.2,
    "012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
    "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
    "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
    "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5.0,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3, "102011": 7.0, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
    "102201": 5.3, "102211": 2.1, "102221": 1.3, "110000": 9.5, "110001": 9.0, "110010": 8.8,
    "110011": 7.6, "110020": 7.6, "110021": 7.0, "110100": 9.0, "110101": 7.7, "110110": 7.5,
    "110111": 6.2, "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
    "110211": 5.9, "110220": 5.2, "110221": 3.0, "111000": 8.9, "111001": 7.8, "111010": 7.6,
    "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
    "111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7,
    "111211": 2.9, "111220": 2.4, "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3.0,
    "112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
    "200200": 7.0, "200201": 5.4, "200210": 5.2, "200211": 4.0, "200220": 4.0, "200221": 2.2,
    "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
    "201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
    "202001": 6.4, "202011": 5.1, "202021": 2.0, "202101": 4.7, "202111": 2.1, "202121": 1.1,
    "202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8, "210001": 7.5, "210010": 7.3,
    "210011": 5.3, "210020": 6.0, "210021": 5.0, "210100": 7.3, "210101": 5.5, "210110": 5.9,
    "210111": 4.0, "210120": 4.1, "210121": 2.0, "210200": 5.4, "210201": 4.3, "210210": 4.5,
    "210211": 2.2, "210220": 2.0, "210221": 1.1, "211000": 7.5, "211001": 5.5, "211010": 5.8,
    "211011": 4.5, "211020": 4.0, "211021": 2.1, "211100": 6.1, "211101": 5.1, "211110": 4.8,
    "211111": 1.8, "211120": 2.0, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7,
    "211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4,
    "212101": 2.4, "212111": 1.2, "212121": 0.5, "212201": 1.0, "212211": 0.3, "212221": 0.1,
}
# fmt: on


def read_vector(vector: str) -> dict[str, str] | None:
    """The metrics of a CVSS 4.0 vector string, or None if it is not a valid one."""
    pieces = str(vector).strip().split("/")
    if pieces[0] != "CVSS:4.0":
        return None
    metrics: dict[str, str] = {}
    for piece in pieces[1:]:
        name, _, value = piece.partition(":")
        allowed = BASE.get(name) or OPTIONAL.get(name)
        if allowed is None or value not in allowed or not value or name in metrics:
            return None
        metrics[name] = value
    if any(name not in metrics for name in BASE):
        return None
    return metrics


def _effective(metrics: dict[str, str]) -> dict[str, str]:
    """The value each metric counts as, once "not defined" and the modified metrics are applied."""
    values = {}
    for name in (*BASE, "E", "CR", "IR", "AR"):
        value = metrics.get(name, "X")
        if value == "X":
            value = DEFAULTS[name]
        modified = metrics.get("M" + name, "X")
        values[name] = value if modified == "X" else modified
    return values


def _levels(values: dict[str, str], metrics: dict[str, str]) -> tuple[int, int, int, int, int, int]:
    """Which level of each of the six sets the vector falls in. 0 is the worst."""
    network = [values["AV"] == "N", values["PR"] == "N", values["UI"] == "N"]
    if all(network):
        eq1 = 0
    elif any(network) and values["AV"] != "P":
        eq1 = 1
    else:
        eq1 = 2
    eq2 = 0 if values["AC"] == "L" and values["AT"] == "N" else 1
    if values["VC"] == "H" and values["VI"] == "H":
        eq3 = 0
    elif "H" in (values["VC"], values["VI"], values["VA"]):
        eq3 = 1
    else:
        eq3 = 2
    if "S" in (metrics.get("MSI"), metrics.get("MSA")):
        eq4 = 0
    elif "H" in (values["SC"], values["SI"], values["SA"]):
        eq4 = 1
    else:
        eq4 = 2
    eq5 = "APU".index(values["E"])
    paired = (("CR", "VC"), ("IR", "VI"), ("AR", "VA"))
    eq6 = 0 if any(values[need] == "H" and values[impact] == "H" for need, impact in paired) else 1
    return eq1, eq2, eq3, eq4, eq5, eq6


def _start(levels: tuple[int, ...]) -> Fraction | None:
    found = TABLE.get("".join(str(level) for level in levels))
    return None if found is None else Fraction(round(found * 10), 10)


def _split(vector: str) -> dict[str, str]:
    return dict(piece.split(":") for piece in vector.split("/"))


def score(vector: str) -> float | None:
    """Score for a CVSS 4.0 vector string, or None if the string is not a valid 4.0 vector.

    Threat and environmental metrics are used when the vector has them, so the
    result is the number the FIRST calculator shows for the same string.
    """
    metrics = read_vector(vector)
    if metrics is None:
        return None
    values = _effective(metrics)
    if all(values[name] == "N" for name in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    levels = _levels(values, metrics)
    eq1, eq2, eq3, eq4, eq5, eq6 = levels
    start = _start(levels)
    if start is None:
        return None

    # The score one level down in each set, where there is one. Sets 3 and 6
    # move together: which of the two steps down depends on where they stand.
    def down(**changes: int) -> Fraction | None:
        moved = dict(zip(("eq1", "eq2", "eq3", "eq4", "eq5", "eq6"), levels))
        moved.update(changes)
        return _start(tuple(moved.values()))

    if (eq3, eq6) == (0, 0):
        both = [found for found in (down(eq6=1), down(eq3=1)) if found is not None]
        lower_3_6 = max(both) if both else None
    elif (eq3, eq6) == (1, 0):
        lower_3_6 = down(eq6=1)
    elif eq6 == 1 and eq3 in (0, 1):
        lower_3_6 = down(eq3=eq3 + 1)
    else:
        lower_3_6 = down(eq3=eq3 + 1, eq6=eq6 + 1)
    lower = (down(eq1=eq1 + 1), down(eq2=eq2 + 1), lower_3_6, down(eq4=eq4 + 1), down(eq5=eq5 + 1))

    # The first worst vector of this combination that the vector is nowhere worse than.
    distances: dict[str, int] = {}
    for parts in product(WORST_1[eq1], WORST_2[eq2], WORST_3_6[(eq3, eq6)], WORST_4[eq4]):
        worst = _split("/".join(parts))
        distances = {name: STEPS[name][values[name]] - STEPS[name][worst[name]] for name in STEPS}
        if all(distance >= 0 for distance in distances.values()):
            break

    depths = (DEPTH_1[eq1], DEPTH_2[eq2], DEPTH_3_6[(eq3, eq6)], DEPTH_4[eq4])
    drops = []
    for group, depth, below in zip(GROUPS, depths, lower):
        if below is not None:
            drops.append((start - below) * Fraction(sum(distances[name] for name in group), depth))
    if lower[4] is not None:
        # The exploit-maturity set has one vector per level, so there is nothing to interpolate.
        drops.append(Fraction(0))
    result = start - (sum(drops) / len(drops) if drops else 0)
    result = min(max(result, Fraction(0)), Fraction(10))
    return int(result * 10 + Fraction(1, 2)) / 10
