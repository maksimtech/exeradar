"""Every row of an annex table is read, not only the first.

`_annex_point` read `rows[0]` of a point's table and nothing after it: a table
holding the points 1) and 2) gave "Allegato I, Parte I" = "1) uno", and "due"
was neither in the text nor in its hash (#108). The recorded CRA excerpt lays
out one point per table; the pages here are built in the test, in its layout
(a label cell and a text cell).
"""

from __future__ import annotations

from exeradar.law_fetcher import parse_articles

PART_I = "Allegato I, Parte I"


def row(label: str, text: str, nested: str = "") -> str:
    return f"<tr><td><p>{label}</p></td><td><p>{text}</p>{nested}</td></tr>"


def table(*rows: str) -> str:
    return "<table><tbody>" + "".join(rows) + "</tbody></table>"


def annex(*tables: str) -> str:
    return '<div id="anx_I"><p>Parte I</p>' + "".join(tables) + "</div>"


def test_two_points_in_one_table_are_both_read():
    texts = parse_articles(annex(table(row("1)", "uno"), row("2)", "due"))), (PART_I,))
    assert texts[PART_I] == "1) uno\n2) due"
    assert texts[f"{PART_I}(1)"] == "1) uno"
    assert texts[f"{PART_I}(2)"] == "2) due"


def test_a_row_without_a_label_continues_the_point_before_it():
    texts = parse_articles(annex(table(row("1)", "uno,"), row("", "che continua"))), (PART_I,))
    assert texts[f"{PART_I}(1)"] == "1) uno, che continua"
    assert texts[PART_I] == "1) uno, che continua"


def test_a_row_without_a_label_before_any_point_is_no_point():
    """As before, when such a row was first and the whole table was skipped; the
    points after it are now read."""
    texts = parse_articles(annex(table(row("", "intestazione"), row("1)", "uno"))), (PART_I,))
    assert texts[f"{PART_I}(1)"] == "1) uno"
    assert texts[PART_I] == "1) uno"


def test_lettered_points_belong_to_the_row_that_holds_them():
    page = annex(table(row("1)", "uno"), row("2)", "due:", table(row("a)", "lettera a"), row("b)", "lettera b")))))
    texts = parse_articles(page, (PART_I,))
    assert texts[f"{PART_I}(2)(a)"] == "a) lettera a"
    assert texts[f"{PART_I}(2)(b)"] == "b) lettera b"
    assert f"{PART_I}(1)(a)" not in texts


def test_one_point_per_table_reads_as_before():
    texts = parse_articles(annex(table(row("1)", "uno")), table(row("2)", "due"))), (PART_I,))
    assert texts[PART_I] == "1) uno\n2) due"
