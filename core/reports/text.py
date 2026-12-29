"""
Make model-written report text render faithfully (S2-F06, S2-F16).

S2-F06: the model sometimes double-escapes line breaks, so a field arrives as
"line one\\nline two" (a backslash and an "n") and the DOCX showed a literal
"\\n". unescape_model_text() turns those into real line breaks, but only when
every backslash in the text is part of \\n, \\r or \\t. Evidence often quotes
Windows paths ("C:\\new\\temp"), and those must not be changed.

S2-F16: reportlab's Paragraph reads its text as markup, so evidence such as
"<VirtualHost *:80>" or "permit <any> to <dmz>" was silently dropped from the
PDF. pdf_markup() escapes the text and keeps line breaks.
"""
import re
from xml.sax.saxutils import escape

_ESCAPED_BREAK = re.compile(r"\\(r\\n|n|r|t)")
_ANY_BACKSLASH = re.compile(r"\\")


def unescape_model_text(text):
    if not isinstance(text, str) or "\\" not in text:
        return text
    if not _ESCAPED_BREAK.search(text):
        return text
    if _ANY_BACKSLASH.search(_ESCAPED_BREAK.sub("", text)):
        return text  # other backslashes too: a path or a regex, leave it alone
    return (text.replace("\\r\\n", "\n").replace("\\n", "\n")
                .replace("\\r", "\n").replace("\\t", "\t"))


def pdf_markup(text):
    """Escape model text for a reportlab Paragraph and keep its line breaks."""
    if not text:
        return ""
    return escape(str(text)).replace("\r\n", "\n").replace("\n", "<br/>")
