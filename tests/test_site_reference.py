"""Website documentation keeps the compiled CLI help and page content."""

import hashlib
import shutil

import pytest

from scripts.site_reference import page_text, reference_page, version_assets, write_agent_text


@pytest.mark.parametrize("changed_asset", ("site.css", "search.js"))
def test_asset_versions_follow_only_the_referenced_file(tmp_path, changed_asset):
    assets = tmp_path / "assets"
    assets.mkdir()
    css = assets / "site.css"
    css.write_bytes(b"body {}")
    script = assets / "search.js"
    script.write_bytes(b"search()")
    layout = tmp_path / "_layouts" / "default.html"
    layout.parent.mkdir()
    source = (
        '<link rel="stylesheet" href="/assets/site.css">'
        "<script src='/assets/search.js'></script>"
        '<script src="https://example.org/assets/search.js"></script>'
    )

    def build():
        layout.write_text(source)
        version_assets(tmp_path)
        return layout.read_text()

    first = build()
    css_hash = hashlib.sha256(css.read_bytes()).hexdigest()[:12]
    js_hash = hashlib.sha256(script.read_bytes()).hexdigest()[:12]
    assert f'"/assets/site.css?v={css_hash}"' in first
    assert f"'/assets/search.js?v={js_hash}'" in first
    assert '"https://example.org/assets/search.js"' in first

    assert build() == first
    (tmp_path / "dispatch.md").write_text("New edition")
    assert build() == first
    asset = assets / changed_asset
    original = hashlib.sha256(asset.read_bytes()).hexdigest()[:12]
    asset.write_bytes(asset.read_bytes() + b"\n/* changed */")
    updated = hashlib.sha256(asset.read_bytes()).hexdigest()[:12]
    assert build() == first.replace(original, updated)


def test_cli_page_keeps_native_anchors_and_help(tmp_path):
    native = (
        '<section id="logs"><h2>logs</h2><pre>Read audit events.\n\n'
        'Usage\n  safeyolo logs [--file FILE]\n\n'
        'Details\nAn event can contain &lt;escaped&gt; text and {{ braces }}.</pre></section>'
    )

    page = tmp_path / "cli" / "index.html"
    reference_page(native, page)

    result = page.read_text()
    assert "layout: default" in result
    assert 'href="#logs"' in result and '<h2 id="logs">logs</h2>' in result
    assert '<nav data-pagefind-ignore' in result
    assert "<pre><code>  safeyolo logs [--file FILE]</code></pre>" in result
    assert "<p>An event can contain &lt;escaped&gt; text and {{ braces }}.</p>" in result
    assert "{% raw %}" in result

    with pytest.raises(ValueError, match="every command section"):
        reference_page(native + "<section></section>", tmp_path / "broken.html")


@pytest.mark.skipif(not shutil.which("pandoc"), reason="Pandoc is a Pages build dependency")
def test_agent_versions_keep_text_commands_links_and_diagram_labels(tmp_path):
    for route in ("", "cli", "how-it-works", "journey", "journey/example"):
        directory = tmp_path / route
        directory.mkdir(parents=True, exist_ok=True)
        url = f"https://safeyolo.com/{route + '/' if route else ''}"
        section = route.split("/")[0]
        index = f"{section}/llms.txt" if section in ("journey", "how-it-works") else "llms.txt"
        (directory / "index.html").write_text(
            f'<title>Example</title><meta name="description" content="Current summary">'
            f'<link rel="alternate" type="text/markdown" href="{url}index.md" data-agent-text>'
            f'<link rel="describedby" href="https://safeyolo.com/{index}">'
            '<aside>Share this page</aside><main id="page-content" data-pagefind-body><h1>Example</h1>'
            '<nav>Command index</nav><div><a href="/cli/">CLI</a>'
            '<svg aria-label="Show the request path"><text>Decoration</text></svg>'
            '<pre><code>safeyolo logs list</code></pre></div></main>',
            encoding="utf-8",
        )

    write_agent_text(tmp_path)
    root = (tmp_path / "llms.txt").read_text()
    assert "Current summary" in root
    assert root.index("[SafeYOLO agent skill]") < root.index("## Use SafeYOLO")
    assert "/agent_context/skills/safeyolo/SKILL.md): Read this first" in root
    for route in ("cli", "how-it-works", "journey"):
        assert f"(https://safeyolo.com/{route}/index.md)" in root
        assert (tmp_path / route / "index.md").is_file()
    for section in ("how-it-works", "journey"):
        assert f"(https://safeyolo.com/{section}/llms.txt)" in root
    assert "safeyolo logs list" not in root
    assert "safeyolo logs list" in (tmp_path / "index.md").read_text()
    journey = (tmp_path / "journey" / "llms.txt").read_text()
    assert "(https://safeyolo.com/journey/example/index.md)" in journey
    page = tmp_path / "journey" / "example"
    result = (page / "index.md").read_text()
    assert not list(tmp_path.rglob("llm.txt"))
    assert not (page / "llms.txt").exists()
    assert "[CLI](https://safeyolo.com/cli/)" in result
    assert "Show the request path" in result
    assert "safeyolo logs list" in result
    assert all(text not in result for text in ("Share this page", "Command index", "data:image", "<div>"))


def test_agent_text_requires_the_site_layout():
    with pytest.raises(ValueError, match="no site content region"):
        page_text("<p>Invalid input</p>", "https://safeyolo.com/")
