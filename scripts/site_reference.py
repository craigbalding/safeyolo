#!/usr/bin/env python3
"""Prepare website assets and the CLI page, then generate Markdown companions and agent indexes."""

import argparse
import hashlib
import html
import re
import subprocess
from pathlib import Path
from urllib.parse import urljoin, urlsplit

COMMAND_SECTION = re.compile(r'<section id="([^"]+)"><h2>(.*?)</h2><pre>(.*?)</pre></section>', re.S)
HELP_HEADINGS = {"Usage", "Commands", "Global options", "Options", "Example", "Details", "Start here"}
ALTERNATE = re.compile(r'<link rel="alternate" type="text/markdown" href="([^"]+)" data-agent-text>')
LINK = re.compile(r"""(<a\b[^>]*?\shref\s*=\s*)(["'])(.*?)\2""", re.I | re.S)
SVG = re.compile(r"<svg\b([^>]*)>.*?</svg>", re.I | re.S)
DESCRIPTION = re.compile(r'<meta name="description" content="([^"]*)">')
INDEX = re.compile(r'<link rel="describedby" href="([^"]+)">')
SECTIONS = ("how-it-works", "journey")
LABEL = re.compile(r"""\baria-label=(["'])(.*?)\1""", re.I | re.S)
ASSET_URL = re.compile(
    r"""(<(?:link|script)\b[^>]*?\s(?:href|src)\s*=\s*)(["'])(/assets/[^"'?#]+\.(?:css|js))\2""", re.I
)


def version_assets(site):
    """Version local styles and scripts in the assembled Jekyll sources."""
    versions = {
        "/" + path.relative_to(site).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()[:12]
        for path in (site / "assets").rglob("*")
        if path.suffix in {".css", ".js"}
    }

    def versioned(match):
        prefix, quote, url = match.groups()
        return f"{prefix}{quote}{url}?v={versions[url]}{quote}"

    for path in site.rglob("*.html"):
        source = path.read_text(encoding="utf-8")
        updated = ASSET_URL.sub(versioned, source)
        if updated != source:
            path.write_text(updated, encoding="utf-8")


def reference_page(reference, destination):
    # The CLI emits one section per public path. Preserve its anchors and
    # every help line while giving prose and command syntax different fonts.
    sections = COMMAND_SECTION.findall(reference)
    if not sections or len(re.findall(r"<section\b", reference)) != len(sections):
        raise ValueError("could not read every command section from safeyolo cli reference")
    if len({anchor for anchor, _, _ in sections}) != len(sections):
        raise ValueError("CLI reference contains duplicate command anchors")
    page = [
        "---\nlayout: default\npermalink: /cli/\nagent_text: true\n",
        "title: SafeYOLO CLI reference\ndescription: Commands, options and examples from SafeYOLO’s command-line help.\n---\n",
        '<div class="cli-reference"><h1>CLI reference</h1>',
        '<p>Browse commands, options and examples. In your terminal, add <code>--help</code> to a command for help from your installed version.</p>',
        "{% raw %}",
        '<nav data-pagefind-ignore class="cli-index" aria-label="Command index"><details><summary>All commands</summary><ul>',
    ]
    for anchor, label, _ in sections:
        page.append(f'<li><a href="#{anchor}">{label}</a></li>')
    page.append("</ul></details></nav>")
    for anchor, label, help_text in sections:
        page.append(f'<section class="cli-command"><h2 id="{anchor}">{label}</h2>')
        for block in help_text.strip().split("\n\n"):
            heading, _, body = block.partition("\n")
            if heading in HELP_HEADINGS:
                page.append(f"<h3>{heading}</h3>")
                if heading == "Details":
                    page.append(f"<p>{body}</p>")
                else:
                    page.append(f"<pre><code>{body}</code></pre>")
            else:
                page.append(f"<p>{block}</p>")
        page.append("</section>")
    page.append("{% endraw %}</div>\n")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("x", encoding="utf-8") as output:
        output.write("\n".join(page))


def page_text(rendered, url):
    match = re.search(r'<main id="page-content"(?: data-pagefind-body)?>(.*?)</main>', rendered, re.S)
    if not match:
        raise ValueError(f"{url} has no site content region")
    content = re.sub(r"<nav\b[^>]*>.*?</nav>", "", match[1], flags=re.S)

    def diagram(match):
        label = LABEL.search(match[1])
        return f"<p>{html.escape(html.unescape(label[2]))}</p>" if label else ""

    content = SVG.sub(diagram, content)
    content = LINK.sub(
        lambda m: f'{m[1]}"{html.escape(urljoin(url, html.unescape(m[3])), quote=True)}"',
        content,
    )
    return subprocess.run(
        ["pandoc", "--from=html-native_divs-native_spans", "--to=gfm-raw_html", "--wrap=none"],
        input=content, capture_output=True, text=True, check=True, encoding="utf-8",
    ).stdout.strip()


def write_agent_text(site):
    pages = {}
    home = Path(".")
    for path in sorted(site.rglob("*.html")):
        rendered = path.read_text(encoding="utf-8")
        alternate = ALTERNATE.search(rendered)
        if not alternate:
            continue
        target = html.unescape(alternate[1])
        relative = path.parent.relative_to(site)
        if path.name != "index.html" or urlsplit(target).path != f"/{relative / 'index.md'}":
            raise ValueError(f"{path} has an unexpected Markdown URL: {target}")
        section = relative.parts[0] if relative.parts else ""
        index_path = Path(section) if section in SECTIONS else home
        index = INDEX.search(rendered)
        expected = urljoin(target, f"/{index_path / 'llms.txt'}")
        if not index or html.unescape(index[1]) != expected:
            raise ValueError(f"{path} must link to the agent index at {expected}")
        title = re.search(r"<title>(.*?)</title>", rendered, re.S)
        description = DESCRIPTION.search(rendered)
        if not title or not description:
            raise ValueError(f"{path} has no title or description")
        pages[relative] = (target, html.unescape(title[1]), html.unescape(description[1]), rendered)

    if not {home, Path("cli"), *(Path(section) for section in SECTIONS)} <= pages.keys():
        raise ValueError("missing Markdown links on the home, CLI, explainer or journey index")
    for section in SECTIONS:
        for path in (site / section).rglob("index.html"):
            if path.parent.relative_to(site) not in pages:
                raise ValueError(f"{path} has no Markdown link")

    for relative, (target, _, _, rendered) in pages.items():
        url = urljoin(target, "./")
        body = page_text(rendered, url)
        if not body:
            raise ValueError(f"{url} has no readable content")
        (site / relative / "index.md").write_text(f"{body}\n\nSource: {url}\n", encoding="utf-8")

    def link(label, url, note):
        label = label.replace("[", r"\[").replace("]", r"\]")
        return f"- [{label}]({url}): {note}"

    home_url, _, summary, _ = pages[home]
    cli_url, cli_title, cli_summary, _ = pages[Path("cli")]
    root_index = [
        f"# SafeYOLO\n\n> {summary}",
        "## Start here if you are an agent",
        link(
            "SafeYOLO agent skill",
            "https://raw.githubusercontent.com/craigbalding/safeyolo/master/"
            "cli/src/safeyolo/agent_context/skills/safeyolo/SKILL.md",
            "Read this first to understand how you would work inside SafeYOLO, including "
            "how to discover available capabilities, request approval and respond to blocked actions.",
        ),
        "## Use SafeYOLO",
        "\n".join((
            link(cli_title, cli_url, cli_summary),
            link("SafeYOLO homepage", home_url, "Find installation instructions and an overview."),
        )),
    ]
    for section, heading in zip(SECTIONS, ("Understand the architecture", "Follow operator journeys"), strict=True):
        relative = Path(section)
        target, title, summary, _ = pages[relative]
        root_index.extend((
            f"## {heading}",
            "\n".join((
                link(title, target, summary),
                link(f"{title} index", urljoin(target, "llms.txt"), "Choose a topic or procedure."),
            )),
        ))
        entries = [
            link(page_title, page_url, description)
            for route, (page_url, page_title, description, _) in pages.items()
            if route != relative and route.is_relative_to(relative)
        ]
        section_index = [
            f"# {title}\n\n> {summary}",
            "## Overview",
            link(title, target, "Start with the section overview."),
            "## Pages",
            "\n".join(entries),
        ]
        (site / relative / "llms.txt").write_text("\n\n".join(section_index) + "\n", encoding="utf-8")
    (site / "llms.txt").write_text("\n\n".join(root_index) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    assemble = commands.add_parser("assemble")
    assemble.add_argument("input", type=Path)
    assemble.add_argument("site", type=Path)
    agent_text = commands.add_parser("agent-text")
    agent_text.add_argument("site", type=Path)
    args = parser.parse_args()
    if args.command == "assemble":
        version_assets(args.site)
        reference_page(args.input.read_text(encoding="utf-8"), args.site / "cli/index.html")
    else:
        write_agent_text(args.site)


if __name__ == "__main__":
    main()
