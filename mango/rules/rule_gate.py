"""Port of fwmap m3flow._rule_check to Study chains (fields: via, arguments)."""
import re

FMT_INDEX = {"printf": 0, "fprintf": 1, "syslog": 1, "vprintf": 0, "vfprintf": 1}
BUF_FMT = {"sprintf", "vsprintf"}
BOUNDED = {"snprintf", "vsnprintf", "memmove"}
DST_ARG0 = {"strcpy", "strcat", "sprintf", "vsprintf", "strncpy",
            "snprintf", "vsnprintf", "memcpy", "memmove", "strlcpy", "strlcat"}
# C integer suffixes are part of constant lengths in decompiler output: 0x200u,
# 8UL, 10L. Without them a fixed-size strncpy looked unbounded.
_CONST_LEN = re.compile(r"(?:-?(?:0x[0-9a-fA-F]+|\d+)[uUlL]{0,3}|sizeof\s*\(.*\))")


def _numeric_only(fmt):
    fmt = str(fmt or "").strip()
    if not fmt.startswith('"') or "%n" in fmt:
        return False
    specs = re.findall(r"%[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|j|t)?([a-zA-Z%])", fmt)
    return bool(specs) and all(spec in "diouxXc%" for spec in specs)


def _numeric_format_max_len(fmt):
    """Conservative maximum output length for a numeric-only format string.

    Numeric formatting means the input cannot carry arbitrary bytes, but a
    32-bit ``%d`` still expands to up to 11 characters.  A numeric sprintf into
    a tiny stack buffer can therefore still overflow (for example
    ``sprintf(v4[4], "%d%d:%d", ..., v6)``).  Count the widest normal 32-bit
    representation of each conversion and all literal characters.
    """
    text = str(fmt or "").strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    total = 0
    i = 0
    while i < len(text):
        if text[i] != "%":
            total += 1
            i += 1
            continue
        match = re.match(r"%[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|j|t)?([diouxXc%])",
                         text[i:])
        if not match:
            return None
        conv = match.group(1)
        if conv == "%":
            total += 1
        elif conv == "c":
            total += 1
        else:
            # Signed decimal can be "-2147483648"; unsigned/octal/hex use
            # a similarly small upper bound.  An explicit field width only
            # increases the bound.
            width = re.search(r"%[-+ #0]*(\d+)", match.group(0))
            total += max(11, int(width.group(1)) if width else 0)
        i += len(match.group(0))
    return total


_STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')


def _contains(expression, variable):
    """Match a variable outside string literals.

    A format string such as ``"retry %d\\n"`` contains the character ``d``;
    scanning raw text made a variable named ``d`` look like it appeared in the
    printf format argument and prevented ``via-not-in-sink-args`` demotion.
    """
    if not variable:
        return False
    text = _STRING_LITERAL.sub(" ", str(expression or ""))
    return bool(re.search(rf"\b{re.escape(variable)}\b", text))


_NUMBER = r"(0x[0-9a-fA-F]+|\d+)"


def _capacity(write):
    """Destination capacity from either memory_write shape."""
    write = write or {}
    destination = write.get("destination")
    if isinstance(destination, dict):
        try:
            return int(destination.get("capacity_bytes") or 0)
        except (TypeError, ValueError):
            return 0
    try:
        return int(write.get("capacity") or 0)
    except (TypeError, ValueError):
        return 0


def _length(write):
    write = write or {}
    return str(write.get("length_expression") or write.get("length") or "").strip()


def _length_bound(guard, via):
    """Smallest upper bound on strlen(via) that the guard statements prove."""
    statements = [item for item in str(guard or "").split("\x00") if item.strip()]
    strlen_vars = set()
    for line in statements:
        match = re.search(rf"\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?strlen\s*\(\s*{re.escape(via)}\b", line)
        if match:
            strlen_vars.add(match.group(1))
    bounds = []
    for line in statements:
        direct = re.search(rf"strlen\s*\(\s*{re.escape(via)}[^)]*\)\s*<=?\s*{_NUMBER}", line)
        if direct:
            bounds.append(int(direct.group(1), 0))
            continue
        reverse = re.search(rf"{_NUMBER}\s*>=?\s*strlen\s*\(\s*{re.escape(via)}\b", line)
        if reverse:
            bounds.append(int(reverse.group(1), 0))
            continue
        for name in strlen_vars:
            forward = re.search(rf"\b{re.escape(name)}\b\s*<=?\s*{_NUMBER}", line)
            if forward:
                bounds.append(int(forward.group(1), 0))
                break
            backward = re.search(rf"{_NUMBER}\s*>=?\s*\b{re.escape(name)}\b", line)
            if backward:
                bounds.append(int(backward.group(1), 0))
                break
    return min(bounds) if bounds else None


def classify(chain):
    sink = chain.get("sink", {})
    api = str(sink.get("api") or "")
    args = [str(arg) for arg in (sink.get("arguments") or [])]
    # An induced sink's arguments belong to the wrapper call, not to the inner
    # API, so argument positions (format string, destination) cannot be read
    # from them; judging positions here demotes real wrapper chains.
    induced = bool(sink.get("wrapper"))
    via = str(sink.get("via") or "")
    if not via and args:
        index = sink.get("argument_index")
        if isinstance(index, int) and 0 <= index < len(args):
            via = args[index]
    via = re.sub(r"^\([^)]*\)\s*", "", via.strip())

    # The tainted value is overwritten or replaced before the sink: the chain
    # does not reach it any more (fwmap's kill check).
    if chain.get("taint_killed"):
        return "demoted", "taint-killed"

    # A string validator/content filter was applied to the tainted value
    # between source and sink.  Blacklist filters can be incomplete, so the
    # chain goes to review rather than being silently demoted.
    validator = str(chain.get("validated") or "").strip()
    if validator:
        return "review", "validated-by-" + validator

    # fwmap refuses to confirm a chain whose source cannot be classified; an
    # unknown helper is not request input just because it returns a string.
    kind = str((chain.get("source") or {}).get("kind") or "")
    if kind == "configuration_unverified":
        return "demoted", "config-source"
    if kind in {"controllability_unverified", "unknown", "unresolved"}:
        return "demoted", "unresolved-source"

    # For a two-hop verified wrapper, ``arguments`` are the *outer* call's
    # arguments (kept for provenance); their positions are not the destination
    # / source slots of the inner strcpy/sprintf.  Reading position 0 as the
    # destination demotes real paths such as
    #   sub_B6C60(remoteIp, "255.255.255.255", 4) -> initIpAddrInfo -> strcpy.
    if api in DST_ARG0 and via and args and not sink.get("deep_verified"):
        in_dst = _contains(args[0], via)
        in_src = any(_contains(arg, via) for arg in args[1:])
        if in_dst and not in_src:
            return "demoted", "taint-in-destination"

    # The value was narrowed to an integer before the sink (atoi/strtol), so a
    # numeric format cannot carry an arbitrary string into the buffer/command.
    if chain.get("numeric_narrowed") and api in {"sprintf", "printf", "fprintf",
                                                 "doSystemCmd", "snprintf", "sscanf"}:
        return "demoted", "numeric-narrowed-source"

    write = chain.get("memory_write") or {}

    if api == "sscanf" and via and args:
        in_input = _contains(args[0], via)
        in_dest = any(_contains(arg, via) for arg in args[2:])
        if in_input and not in_dest:
            return "demoted", "sscanf-input-not-destination"
        if len(args) >= 2 and _numeric_only(args[1]):
            return "demoted", "numeric-format-only"

    if api == "strncpy":
        if len(args) < 3 or _CONST_LEN.fullmatch(args[2].strip()):
            return "demoted", "bounded-copy"

    if api in {"memcpy", "memmove", "strncpy"} and len(args) >= 3:
        length = args[2].strip()
        if _CONST_LEN.fullmatch(length) and re.search(rf"\*\s*{re.escape(length)}\b", args[0]):
            return "demoted", "fixed-record-copy"

    # A constant copy whose length fits the destination is bounded, even when
    # the destination is not an array-of-records expression.
    capacity = _capacity(write)
    length = _length(write)
    # An upstream fixed-size copy bounds the value that reaches the sink.
    bounded_source = chain.get("bounded_source")
    if bounded_source is not None and capacity:
        try:
            if int(bounded_source) <= capacity:
                return "demoted", "bounded-source"
        except (TypeError, ValueError):
            pass
    if capacity and api in {"memcpy", "memmove", "strncpy", "strncat"} and _CONST_LEN.fullmatch(length):
        try:
            if int(length.rstrip("uUlL"), 0) <= capacity:
                return "demoted", "bounded-copy-fits-capacity"
        except ValueError:
            pass

    if api in BOUNDED:
        return "demoted", "bounded-copy"

    guard = str(chain.get("guard") or "")
    if str(sink.get("sink_category") or "") == "bof" and guard and via and via != "inline":
        bound = _length_bound(guard, via)
        # Only a bound that is close to the destination capacity is protection;
        # a much smaller bound is usually a lower-bound / format check.
        if bound is not None and capacity and capacity // 2 <= bound <= capacity:
            return "demoted", "length-checked"

    if via and len(args) >= 2 and _contains(args[0], via) and not sink.get("deep_verified"):
        others = args[1:]
        if all(arg.strip().startswith('"') or re.fullmatch(r"-?0x[0-9a-fA-F]+|-?\d+", arg.strip())
               for arg in others):
            return "demoted", "literal-only-args"

    if api in BUF_FMT and len(args) >= 2 and not induced:
        fmt = args[1].strip()
        if not fmt.startswith('"'):
            return "ambiguous", ""
        numeric_max_length = (_numeric_format_max_len(fmt)
                              if _numeric_only(fmt) else None)
        if _numeric_only(fmt):
            # A 32-bit %d can expand to 11 chars.  Only call it harmless when
            # the destination is known and the widest numeric output cannot
            # reach the buffer size (leaving one byte for NUL).
            if numeric_max_length is None or not capacity or numeric_max_length < capacity:
                return "demoted", "numeric-format-only"
        if via:
            index = next((i for i, arg in enumerate(args) if _contains(arg, via)), -1)
            if index >= 2:
                conversions = re.findall(
                    r"%[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|j|t)?([a-zA-Z%])", fmt)
                field = index - 2
                if field < len(conversions) and conversions[field] in "diouxXc%":
                    if (numeric_max_length is not None and capacity
                            and numeric_max_length >= capacity):
                        return "ambiguous", ""
                    return "demoted", "numeric-format-arg"
        return "ambiguous", ""

    preferred = FMT_INDEX.get(api)
    if preferred is not None and via and args and not induced:
        index = next((i for i, arg in enumerate(args) if _contains(arg, via)), -1)
        if index >= 0 and index != preferred:
            return "demoted", "taint-not-in-format"
        if index < 0:
            return "demoted", "via-not-in-sink-args"

    # A literal format on a console/log sink writes text, not a fixed buffer;
    # user data in a %s position is log noise, not a memory-safety bug.
    if api in {"printf", "fprintf", "syslog"} and args and via:
        fmt_index = FMT_INDEX.get(api, 0)
        if fmt_index < len(args):
            fmt = args[fmt_index].strip()
            if fmt.startswith('"') and not _contains(fmt, via):
                return "demoted", "literal-format-console"
    return "ambiguous", ""
