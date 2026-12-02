"""
Normattiva's markers are not the law, and its brackets are only where it put them (#94).

Normattiva wraps amended text in `((` and `))`, inside a `<div class="ins-akn">`,
and uses the same element for two things that are not law text at all: `((57))`,
which points at a footnote at the end of the article, and `((...))`, which
stands where words were repealed. The text was flattened and every `((` and
`))` replaced by a space, so the markers were hashed as " 57" and "...", and
every `))` went with them, including the one that closes a nested reference.

Latent here: art. 24 of D.Lgs. 138/2024 has no markers on its recorded page.
In apkradar and cookieradar CdC 49 and 21 were hashed with " 57"
(maksimtech/apkradar#161). The page below is the recorded one with a phrase of
24(1) rewritten, every other byte as recorded.

The version of the normalisation is kept with each cached entry. An entry
normalised the old way is replaced without a "text changed" notice: its hash
moved because of this code, not of the law.
"""
import json
from dataclasses import replace
from pathlib import Path

import pytest

from exeradar.law_cache import LawCache, merge
from exeradar.law_fetcher import NORMALISATION, Provision, parse_articles

FIXTURES = Path(__file__).parent / "fixtures"
PAGE = (FIXTURES / "normattiva_dlgs138_2024_art24_recorded.html").read_text(encoding="utf-8")
CDC = "dlgs138_2024"   # any act id: the cache keys on it, nothing reads it
DAY1 = "2026-09-19T14:00:00Z"
DAY2 = "2026-12-02T09:30:00Z"
PHRASE = "secondo le modalit&agrave; e i termini di cui agli articoli 30, 31 e 32"
RECORDED_24_1 = parse_articles(PAGE, ("24",))["24(1)"]


def article_24_with(phrase: str) -> str:
    assert PAGE.count(PHRASE) == 1
    return parse_articles(PAGE.replace(PHRASE, phrase), ("24",))["24(1)"]


def test_the_recorded_page_reads_as_before():
    assert "secondo le modalità e i termini di cui agli articoli 30, 31 e 32, " in RECORDED_24_1


# ─── the markers ─────────────────────────────────────────────────────────────

def test_a_footnote_reference_is_not_part_of_the_text():
    assert article_24_with(PHRASE + ' <div class="ins-akn" eId="ins_9">((57))</div>') == RECORDED_24_1


def test_an_omissis_is_not_part_of_the_text():
    phrase = PHRASE.replace("secondo le ", 'secondo le <div class="ins-akn" eId="ins_9">((...))</div> ')

    assert article_24_with(phrase) == RECORDED_24_1


def test_the_amended_text_stays_without_its_brackets():
    phrase = PHRASE.replace(
        "modalit&agrave; e i termini", '<div class="ins-akn" eId="ins_9">((modalit&agrave; e i termini))</div>'
    )

    assert article_24_with(phrase) == RECORDED_24_1


# ─── the law's own brackets ──────────────────────────────────────────────────

@pytest.mark.parametrize("written", [
    "secondo le modalità (di cui all'articolo 2, lettera b)) e i termini",
    "secondo la lettera a))) e i termini",
])
def test_a_double_closing_bracket_of_the_law_is_kept(written):
    assert f"{written}, alla" in article_24_with(written)


def test_a_bracket_pair_outside_an_insertion_is_still_removed():
    """Without the element, `((` then `))` is still Normattiva's: a pair, open
    then closed, as the older pages wrote it."""
    phrase = PHRASE.replace("modalit&agrave; e i termini", "((modalit&agrave; e i termini)) ((57))")

    assert article_24_with(phrase) == RECORDED_24_1


# ─── the cache ───────────────────────────────────────────────────────────────

def test_a_provision_carries_the_normalisation_it_was_hashed_with():
    provision = Provision.from_text("49", "testo", DAY1, CDC)

    assert provision.normalisation == NORMALISATION == 2
    assert provision.to_dict()["normalisation"] == NORMALISATION
    assert Provision.from_dict(provision.to_dict()) == provision


def test_an_entry_written_before_the_version_was_kept_is_version_1():
    entry = Provision.from_text("49", "testo", DAY1, CDC).to_dict()
    del entry["normalisation"]

    assert Provision.from_dict(entry).normalisation == 1


@pytest.mark.parametrize("value", ["2", 2.0, True, None])
def test_a_version_that_is_not_a_whole_number_is_refused(value):
    entry = {**Provision.from_text("49", "testo", DAY1, CDC).to_dict(), "normalisation": value}

    with pytest.raises(TypeError):
        Provision.from_dict(entry)


def test_a_text_hashed_the_old_way_is_replaced_without_a_change_notice():
    old = replace(Provision.from_text("49(1)(g)", "del professionista; 57", DAY1, CDC), normalisation=1)
    new = Provision.from_text("49(1)(g)", "del professionista;", DAY2, CDC)

    provisions, changed = merge({old.key: old}, {new.key: new})

    assert changed == {}
    assert provisions[new.key] == new


def test_the_same_text_hashed_the_old_way_is_brought_to_the_current_version():
    """Most texts never had a marker: their hash is the same both ways. The
    entry keeps its date, and takes the current version, so that a later
    change of the law is reported."""
    old = replace(Provision.from_text("20(1)", RECORDED_24_1, DAY1, CDC), normalisation=1)
    new = Provision.from_text("20(1)", RECORDED_24_1, DAY2, CDC)

    provisions, changed = merge({old.key: old}, {new.key: new})

    assert changed == {}
    assert provisions[new.key].fetched_at == DAY1
    assert provisions[new.key].normalisation == NORMALISATION


def test_a_change_under_the_same_normalisation_is_still_reported():
    old = Provision.from_text("49(1)(g)", "del professionista;", DAY1, CDC)
    new = Provision.from_text("49(1)(g)", "del professionista, modificato;", DAY2, CDC)

    _, changed = merge({old.key: old}, {new.key: new})

    assert changed == {old.key: old.sha256}


def test_an_old_cache_file_is_read_and_rewritten_with_the_version(tmp_path):
    cache = LawCache(tmp_path / "law_cache.json")
    old = Provision.from_text("49(1)(g)", "del professionista; 57", DAY1, CDC).to_dict()
    del old["normalisation"]
    cache.path.write_text(json.dumps({"checked_at": DAY1, "entries": [old]}), encoding="utf-8")
    new = Provision.from_text("49(1)(g)", "del professionista;", DAY2, CDC)

    provisions, changed = cache.update({new.key: new}, checked_at=DAY2)

    assert changed == {}
    assert cache.load()[new.key] == new
