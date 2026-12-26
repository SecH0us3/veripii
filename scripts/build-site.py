#!/usr/bin/env python3
"""Build the published site: site/ plus files generated from the same sources.

Usage: python3 scripts/build-site.py OUTPUT_DIR

Adds index.md (from site/index.html), llms-full.txt (from the documentation)
and sitemap.xml. Nothing generated is committed, so the copies cannot drift.
"""

import json
import posixpath
import re
import shutil
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = "https://veripii.secmy.app/"
REPO = "https://github.com/SecH0us3/veripii/blob/main/"
DOCS = [
    ("User guide", "README.md"),
    ("Security policy", "SECURITY.md"),
    ("Architecture overview", "docs/ARCHITECTURE.md"),
    ("Entry points", "docs/architecture/entry-points.md"),
    ("Scan pipeline", "docs/architecture/scan-pipeline.md"),
    ("Containers and archives", "docs/architecture/containers.md"),
    ("Data safety", "docs/architecture/data-safety.md"),
    ("Crates", "docs/architecture/crates.md"),
]
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"}


class Node:
    def __init__(self, tag, attrs):
        self.tag, self.attrs, self.children = tag, dict(attrs), []

    @property
    def classes(self):
        return (self.attrs.get("class") or "").split()

    def find(self, tag):
        for child in self.children:
            if isinstance(child, Node):
                if child.tag == tag:
                    yield child
                yield from child.find(tag)

    def text(self):
        return "".join(c if isinstance(c, str) else c.text() for c in self.children)


class Tree(HTMLParser):
    def __init__(self):
        super().__init__()
        self.root = Node("root", [])
        self.stack = [self.root]

    def handle_starttag(self, tag, attrs):
        node = Node(tag, attrs)
        self.stack[-1].children.append(node)
        if tag not in VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self.stack[-1].children.append(Node(tag, attrs))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        self.stack[-1].children.append(data)


def url(href):
    return href if re.match(r"[a-z]+:", href) else SITE + href


def inline(node):
    """Markdown for the text of one block."""
    out = ""
    for child in node.children:
        if isinstance(child, str):
            out += re.sub(r"\s+", " ", child)
            continue
        body = inline(child)
        if child.tag == "code":
            out += f"`{body}`"
        elif child.tag == "b":
            out += f"**{body}**" + (": " if "checks" in node.attrs.get("data-list", "") else "")
        elif child.tag == "em":
            out += body if node.tag == "h1" else f"*{body}*"
        elif child.tag == "a" and not child.attrs.get("href", "#").startswith("#"):
            out += f"[{body}]({url(child.attrs['href'])})"
        elif child.tag != "svg":
            out += body
    return out


def blocks(node, out, list_class=""):
    for child in node.children:
        if not isinstance(child, Node):
            continue
        tag, classes = child.tag, child.classes
        # Controls, thumbnails and the light copies of pictures repeat other content.
        if tag in {"head", "header", "svg", "fieldset", "input", "figcaption", "script"} or "thumbs" in classes or "on-light" in classes:
            continue
        if tag in {"h1", "h2", "h3"}:
            out.append("#" * int(tag[1]) + " " + inline(child).strip())
        elif tag == "pre":
            out.append("```\n" + child.text().strip("\n") + "\n```")
        elif tag == "p" and {"tags", "lead", "codes"} & set(classes):
            items = [inline(s).strip() for s in child.children if isinstance(s, Node)]
            out.append("\n".join(f"- {item}" for item in items))
        elif tag in {"p", "footer"}:
            out.append(inline(child).strip())
        elif tag == "ul":
            items = []
            for li in child.find("li"):
                li.attrs["data-list"] = " ".join(classes)
                items.append("- " + inline(li).strip())
            out.append("\n".join(items))
        elif tag == "a" and "dl" in classes:
            label = ": ".join(inline(c).strip().strip("*") for c in child.children if isinstance(c, Node))
            out.append(f"- [{label.replace('**', '')}]({child.attrs['href']})")
        elif tag == "a" and "proof" in classes:
            out.append(inline(child).strip())
        elif tag == "img":
            out.append(f"![{child.attrs.get('alt', '')}]({url(child.attrs['src'])})")
        else:
            blocks(child, out)


def page_markdown(html):
    tree = Tree()
    tree.feed(html)
    out = []
    blocks(tree.root, out)
    links = [
        f"- [{a.text().strip()}]({a.attrs['href']})"
        for header in tree.root.find("header")
        for a in header.find("a")
        if a.attrs.get("href", "").startswith("https:")
    ]
    out.append("## Links\n\n" + "\n".join(links))
    return "\n\n".join(b for b in out if b) + "\n"


def normalize_picture(block):
    """Convert a <picture>...</picture> HTML block into a Markdown image."""
    tree = Tree()
    tree.feed(block)
    for img in tree.root.find("img"):
        src = img.attrs.get("src", "")
        alt = img.attrs.get("alt", "")
        if src.startswith("site/"):
            src = url(src.removeprefix("site/"))
        else:
            src = url(src)
        return f"![{alt}]({src})"
    return ""


def doc_section(title, path):
    """One document under an H2: headings demoted, repository links made absolute."""
    out, fence, picture_lines = [f"## {title}", ""], None, None
    base = posixpath.dirname(path)

    def absolute(match):
        target = match[1]
        if re.match(r"[a-z]+:", target):
            return match[0]
        if target.startswith("#"):
            return f"]({REPO}{path}{target})"
        return f"]({REPO}{posixpath.normpath(posixpath.join(base, target))})"

    for number, line in enumerate((ROOT / path).read_text(encoding="utf-8").splitlines()):
        marker = re.match(r"\s*(`{3,}|~{3,})", line)
        if marker:
            if fence is None:
                fence = marker[1]
            elif marker[1].startswith(fence):
                fence = None
        elif fence is None:
            if picture_lines is not None:
                picture_lines.append(line)
                if "</picture>" in line:
                    md = normalize_picture("\n".join(picture_lines))
                    if md:
                        out.append(md)
                    picture_lines = None
                continue
            if line.lstrip().startswith("<picture"):
                if "</picture>" in line:
                    md = normalize_picture(line)
                    if md:
                        out.append(md)
                else:
                    picture_lines = [line]
                continue
            if number == 0 and line.startswith("# "):
                continue
            if re.match(r"#{1,5} ", line):
                line = "#" + line
            line = re.sub(r"\]\(([^)\s]+)\)", absolute, line)
        out.append(line)
    return "\n".join(out).strip() + "\n"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    target = Path(sys.argv[1])
    shutil.copytree(ROOT / "site", target, dirs_exist_ok=True)

    html = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    json.loads(re.search(r'<script type="application/ld\+json">(.*?)</script>', html, re.S)[1])
    (target / "index.md").write_text(page_markdown(html), encoding="utf-8")

    intro = "# veripii\n\n> Offline scanner for personal and payment data: the full documentation in one file.\n"
    full = "\n".join([intro] + [doc_section(*doc) for doc in DOCS])
    if "<picture" in full or "site/img/" in full:
        sys.exit("llms-full.txt still contains raw <picture> or relative site/img/ paths")
    (target / "llms-full.txt").write_text(full, encoding="utf-8")

    # The date the page last changed in Git; needs the full history.
    modified = subprocess.run(
        ["git", "log", "-1", "--format=%cI", "--", "site/index.html"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout.strip()
    if not modified:
        sys.exit("no commit date for site/index.html")
    (target / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url>\n    <loc>{SITE}</loc>\n    <lastmod>{modified}</lastmod>\n  </url>\n"
        "</urlset>\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
