"""Escape presentation text without interpreting terminal or HTML controls."""

import html


def terminal_text(text: str) -> str:
    return "".join(char if char.isprintable() else "?" for char in text)


def markdown_text(text: str) -> str:
    return html.escape(terminal_text(text)).replace("`", "&#96;").replace("|", "\\|")
