"""FWMap catalog matching for static authentication indicators."""
from pathlib import Path
import re


def catalog_path() -> str:
    return str(Path(__file__).with_name("auth.txt"))


def load_catalog(path: str | None = None) -> tuple[set[str], list[tuple[str, re.Pattern]]]:
    funcs: set[str] = set()
    inlines: list[tuple[str, re.Pattern]] = []
    with open(path or catalog_path(), encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            kind, value = parts
            if kind == "func":
                funcs.add(value)
            elif kind == "inline":
                inlines.append((value, re.compile(value, re.I)))
    return funcs, inlines


def _line_of(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    line = text[start:end if end >= 0 else len(text)]
    return " ".join(line.split())[:160]


def find_auth_evidence(c_text: str, funcs: set[str],
                       inlines: list[tuple[str, re.Pattern]]) -> tuple[str, str] | None:
    """在一段反编译 C 里找鉴权证据，返回 (证据说明, 所在行)。找不到返回 None。"""
    for name in sorted(funcs):
        m = re.search(rf"\b{re.escape(name)}\s*\(", c_text)
        if m:
            return (f"调用鉴权函数 {name}()", _line_of(c_text, m.start()))
    for pat, rx in inlines:
        m = rx.search(c_text)
        if m:
            return (f"内联会话检查（{pat}）", _line_of(c_text, m.start()))
    return None
