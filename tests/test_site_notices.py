"""ISC-73: the site shows the upstream notices under every view."""

import re
from html import unescape
from pathlib import Path

from tip_mcp.schema import NOTICES

HTML = (Path(__file__).resolve().parents[1] / "docs" / "index.html").read_text(encoding="utf-8")


def _footer():
    m = re.search(r'<footer class="site-notices"[^>]*>(.*?)</footer>', HTML, re.S)
    assert m, "no notices footer"
    return unescape(re.sub(r"<[^>]+>", "", m.group(1)))


def test_footer_carries_every_notice():
    text = " ".join(_footer().split())
    assert "© The MITRE Corporation" in text
    assert "reproduced and distributed with the permission of The MITRE Corporation" in text
    assert NOTICES["nvd"] in text
    assert "FIRST EPSS" in text
    assert "github.com/NullSpace-BitCradle/Threat_Intelligence_Pipeline" in text


def test_footer_links_the_mitre_terms_and_the_repo():
    m = re.search(r'<footer class="site-notices".*?</footer>', HTML, re.S).group(0)
    assert 'href="https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"' in m
    assert 'href="https://github.com/NullSpace-BitCradle/Threat_Intelligence_Pipeline#license"' in m


def test_footer_sits_outside_every_view():
    """A view that is hidden must not hide the notices."""
    footer_at = HTML.index('<footer class="site-notices"')
    for view in re.findall(r'<div id="(page-[a-z-]+)"', HTML):
        assert HTML.index(f'<div id="{view}"') < footer_at, view
    assert "<script" not in HTML[HTML.index("<body"):footer_at]
    assert 'style="' not in re.search(r'<footer class="site-notices".*?</footer>', HTML, re.S).group(0)
