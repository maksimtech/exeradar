"""A lettered point of an annex is a table in its numbered point, not any table below it.

`_parse_annex` registered as `ref(letter)` every table at any depth under a
numbered point, so a sub-point nested in a lettered one was read as a lettered
point too. A roman (i) inside j) is labelled like the letter i), and it came
after it: "Allegato I, Parte I(2)(i)" held the text of the roman sub-point of
j) instead of point i). The recorded excerpt of the CRA has no roman
sub-points, and the points exeradar cites were right; the pages here are built
in the test, in the layout of that excerpt (a label cell and a text cell).
"""

from __future__ import annotations

from exeradar.law_fetcher import parse_articles

PART_I = "Allegato I, Parte I"


def point(label: str, text: str, nested: str = "") -> str:
    return f"<table><tbody><tr><td><p>{label}</p></td><td><p>{text}</p>{nested}</td></tr></tbody></table>"


def annex(*points: str) -> str:
    return '<div id="anx_I"><p>Parte I</p>' + "".join(points) + "</div>"


PAGE = annex(point("2)", "due:", point("i)", "lettera i vera") + point("j)", "lettera j:",
                                                                       point("(i)", "romano dentro j"))))


def test_a_roman_sub_point_does_not_take_the_place_of_letter_i():
    texts = parse_articles(PAGE, (PART_I,))
    assert texts[f"{PART_I}(2)(i)"] == "i) lettera i vera"


def test_the_roman_sub_point_stays_in_the_text_of_its_letter():
    texts = parse_articles(PAGE, (PART_I,))
    assert texts[f"{PART_I}(2)(j)"] == "j) lettera j: (i) romano dentro j"
    assert "romano dentro j" in texts[f"{PART_I}(2)"]


def test_a_lettered_point_wrapped_in_a_block_is_still_found():
    """Only tables stop the search: a div around a lettered point is not a level."""
    page = annex(point("3)", "tre:", f"<div>{point('a)', 'lettera a')}</div>"))
    assert parse_articles(page, (PART_I,))[f"{PART_I}(3)(a)"] == "a) lettera a"
