"""Every text of the web interface must have a German translation."""
import re
from pathlib import Path

import pytest

messages = pytest.importorskip("babel.messages")
from babel.messages.extract import extract_from_dir  # noqa: E402
from babel.messages.pofile import read_po  # noqa: E402

WEB = Path(__file__).parents[1] / "web"
METHODS = [("**.py", "python"), ("templates/**.html", "jinja2")]
KEYWORDS = {"_": None, "_l": None, "N_": None, "gettext": None}


def test_german_is_complete():
    with (WEB / "translations/de/LC_MESSAGES/messages.po").open("rb") as handle:
        catalog = read_po(handle, locale="de")
    translated = {m.id: m.string for m in catalog if m.id and m.string and not m.fuzzy}
    used = {entry[2] for entry in extract_from_dir(WEB, METHODS, keywords=KEYWORDS)}
    assert used - translated.keys() == set(), "run the commands from the README"
    assert translated.keys() - used == set(), "obsolete translations"
    for source, target in translated.items():
        placeholders = re.compile(r"%\(\w+\)s")
        assert sorted(placeholders.findall(source)) == sorted(placeholders.findall(target)), source
