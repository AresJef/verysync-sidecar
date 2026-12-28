"""Parse Markdown links and anchors without accessing the filesystem."""
import html
from pathlib import PurePosixPath
import re
import urllib.parse


def require(condition, message):
    if not condition:
        raise ValueError(message)


def markdown_prose(source, *, governance=False):
    """Remove container prefixes and fenced examples before inline parsing."""
    fence = None
    previous_depth = 0
    list_indent = 0
    for line in source.splitlines():
        prefix = re.match(r"^(?:[ \t]*(?:>[ \t]?|(?:[-*+]|\d+[.)])[ \t]+))*", line)[0]
        original = line
        line = line[len(prefix):].lstrip()
        depth = prefix.count(">")
        if fence and depth < quote_depth:
            fence = None
        if fence:
            if depth == quote_depth and fence.fullmatch(line):
                fence = None
            continue
        if governance:
            # A fresh list marker always starts an item. Continuations must
            # retain its indentation as well as the blockquote depth.
            item = re.search(r"[-*+]|\d+[.)]", prefix)
            indent = len(original[:len(original) - len(line)].expandtabs(4))
            if item or depth != previous_depth or indent < list_indent:
                yield ""
                list_indent = 0
            if item:
                list_indent = indent
            previous_depth = depth
        opening = re.match(r"^(`{3,}|~{3,})", line)
        if opening and (opening[1][0] == "~" or "`" not in line[opening.end():]):
            marker = opening[1]
            quote_depth = depth
            fence = re.compile(rf"{marker[0]}{{{len(marker)},}}[ \t]*")
            yield ""
        else:
            yield line


def inline_destination(text, start):
    """Read through balanced parentheses, stopping before an optional title."""
    while start < len(text) and text[start].isspace():
        start += 1
    if text.startswith("<", start):
        end = text.find(">", start)
        require(end >= 0 and "\n" not in text[start:end], "invalid package link destination")
        return text[start + 1:end], end + 1
    depth = 0
    end = start
    while end < len(text) and not text[end].isspace():
        if text[end] == "(":
            depth += 1
        elif text[end] == ")":
            if not depth:
                break
            depth -= 1
        end += 1
    require(not depth, "invalid package link parentheses")
    return text[start:end], end


HTML_TAG = re.compile(r"""<([a-z][\w:-]*)\b((?:[^<>"']|"[^"]*"|'[^']*')*)>""", re.I)


def html_links(prose):
    targets = []
    anchors = set()
    # Parse quoted attributes as units so text within another attribute cannot
    # masquerade as a destination. Reject unsupported or incomplete link tags.
    attribute = re.compile(r"""\s+([\w:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>\x60]+)))?""")
    for opening in re.finditer(r"<(?:a|img)(?=[\s/>]|$)", prose, re.I):
        require(HTML_TAG.match(prose, opening.start()), "invalid package link tag")
    for match in HTML_TAG.finditer(prose):
        element = match[1].lower()
        destination = {"a": "href", "img": "src"}.get(element)
        attributes = match[2].rstrip().removesuffix("/")
        position = 0
        seen = set()
        while attributes[position:].strip():
            field = attribute.match(attributes, position)
            if not field:
                require(not destination, "invalid package link attributes")
                break
            position = field.end()
            key = field[1].lower()
            value = next((part for part in field.groups()[1:] if part is not None), "")
            if key == destination:
                require(value and key not in seen, "invalid package link attribute")
                targets.append(html.unescape(value))
            if key in ("id", "name") and value:
                anchors.add(html.unescape(value))
            seen.add(key)
        require(element != "img" or "src" in seen, "invalid package link image")
    return anchors, targets


def heading_anchors(prose, code):
    headings = set()
    counts = {}
    previous = ""
    for line in prose.splitlines():
        atx = re.fullmatch(r"#{1,6}[ \t]+(.+)", line)
        if atx:
            title = re.sub(r"\s+#+\s*$", "", atx[1])
        elif previous and re.fullmatch(r"(?:=+|-+)\s*", line):
            title = previous
        else:
            previous = line
            continue
        previous = ""
        title = re.sub(r"</[a-zA-Z][\w:-]*\s*>", "", HTML_TAG.sub("", title))
        title = re.sub(r"!?\[([^\]]*)\]\[[^\]]*\]", r"\1", title)
        title = re.sub(r"(?<!\w)(_+)(.+?)\1(?!\w)", r"\2", title)
        title = re.sub(r"\0(\d+)\0", lambda m: code[int(m[1])], title)
        base = re.sub(r"[^\w -]", "", html.unescape(title).strip().lower()).replace(" ", "-")
        slug = base
        index = counts.get(base, 0)
        while slug in headings:
            index += 1
            slug = f"{base}-{index}"
        counts[base] = index
        headings.add(slug)
    return headings


CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.DOTALL)


def _masked_prose(source):
    code = []

    def hide_code(match):
        code.append(match[2])
        return f"\0{len(code) - 1}\0"

    prose = "\n".join(markdown_prose(source))
    prose = "\n\n".join(CODE_SPAN.sub(hide_code, block) for block in prose.split("\n\n"))
    return prose, code


def governance_document(source):
    """Collect anchors, destinations and explicit reference labels within paragraphs."""
    prose = "\n".join(markdown_prose(source, governance=True))
    code = []

    def hide_code(match):
        code.append(match[2])
        return f"\0{len(code) - 1}\0"

    def normalize(label):
        label = re.sub(r"\0(\d+)\0", lambda match: code[int(match[1])], label)
        return " ".join(label.split()).casefold()

    # Keep inline links separate from adjacent labels and ignore their titles.
    title = re.compile(r'''\s*(?:(?:"[^"]*"|'[^']*'|\([^)]*\))\s*)?\)''')
    # A parenthesized title must escape both literal parentheses. Consume
    # escapes in pairs so a doubled backslash cannot hide the closing delimiter.
    definition_title = re.compile(
        r"[ \t]*(?:\n[ \t]*)?"
        r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^()\\])*\))"""
        r"[ \t]*$",
        re.MULTILINE | re.DOTALL,
    )
    line_end = re.compile(r"[ \t]*$", re.MULTILINE)
    # Scan code and links in source order. A definition owns its raw title
    # before any backticks in that title can be interpreted as inline code.
    opening = re.compile(CODE_SPAN.pattern + r"|\]\(|^\[(?P<label>[^\[\]]+)\]:",
                         re.MULTILINE | re.DOTALL)
    boundary = re.compile(r"\n(?=\n|#{1,6}(?:[ \t]|$)|(?:\*[ \t]*){3,}$|"
                          r"(?:_[ \t]*){3,}$|(?:-[ \t]*){3,}$)", re.MULTILINE)
    definitions = set()
    references = set()
    targets = []
    paragraphs = []
    for block in boundary.split(prose):
        visible = []
        cursor = 0
        while match := opening.search(block, cursor):
            if match[1] is not None:
                visible.append(block[cursor:match.start()])
                visible.append(hide_code(match))
                cursor = match.end()
                continue
            target, end = inline_destination(block, match.end())
            if match["label"] is None:
                closing = title.match(block, end)
                require(closing, "invalid package link title or closing parenthesis")
                visible.append(block[cursor:match.start() + 1])
                # Adjacent labels across a removed URL are not a reference.
                visible.append(None)
                cursor = closing.end()
            else:
                # A definition has no closing ')' delimiter. Reject a partial
                # destination before recording either the label or the target.
                require(target and (end == len(block) or block[end].isspace()),
                        "invalid reference destination")
                require("<" not in target and ">" not in target, "invalid reference brackets")
                # Only a complete title can claim the following line. Otherwise
                # leave its newline in the visible prose for headings and links.
                tail = definition_title.match(block, end) or line_end.match(block, end)
                require(tail, "invalid reference definition tail")
                label = CODE_SPAN.sub(hide_code, match["label"])
                definitions.add(normalize(label))
                visible.append(block[cursor:match.start()] + f"[{label}]:")
                cursor = tail.end()
            targets.append(html.unescape(target))
        visible.append(block[cursor:])
        paragraphs.append("".join(part for part in visible if part is not None))
        reference_text = "".join(" " if part is None else part for part in visible)
        for match in re.finditer(r"\[([^\[\]]*)\]\[([^\[\]]*)\]", reference_text):
            references.add(normalize(match[2] or match[1]))
    text = "\n".join(paragraphs)
    anchors, raw_links = html_links(text)
    return anchors | heading_anchors(text, code), targets + raw_links, definitions, references


def reference_labels(source):
    """Return normalized definition and explicit full/collapsed reference labels."""
    _, _, definitions, references = governance_document(source)
    return definitions, references


def markdown_document(source):
    prose, code = _masked_prose(source)
    targets = []
    visible = []
    cursor = 0

    title = re.compile(r'''\s*(?:(?:"[^"]*"|'[^']*'|\([^)]*\))\s*)?\)''')
    for match in re.finditer(r"\]\(|^\[[^\]\n]+\]:", prose, re.MULTILINE):
        target, end = inline_destination(prose, match.end())
        if match[0] == "](":
            closing = title.match(prose, end)
            require(closing, "invalid package link title or closing parenthesis")
            # Keep the label for heading slugs, but omit destinations and titles.
            visible.append(prose[cursor:match.start() + 1])
            cursor = closing.end()
        targets.append(html.unescape(target))

    visible.append(prose[cursor:])
    text = "".join(visible)
    anchors, raw_links = html_links(text)
    return anchors | heading_anchors(text, code), targets + raw_links


def relative_destination(path, target, error):
    """Return the normalized path and the still-encoded fragment, if present."""
    require(not re.search(r"%(?![0-9a-fA-F]{2})", target), error)
    location, separator, fragment = target.partition("#")
    name = urllib.parse.unquote(location.partition("?")[0], errors="strict")
    require(name or (not location and separator), error)
    require(not name.startswith("/") and "\\" not in name, error)
    parts = list(PurePosixPath(path).parent.parts)
    for part in PurePosixPath(name).parts:
        if part == "..":
            require(parts, error)
            parts.pop()
        else:
            parts.append(part)
    resolved = "/".join(parts) if name else path
    return resolved, fragment if separator else None


def decode_fragment(fragment):
    return urllib.parse.unquote(fragment, errors="strict")
