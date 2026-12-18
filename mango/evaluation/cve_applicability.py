"""CVE applicability: product identity first, then version range.

This is intentionally separate from name matching. A function/route name hit
only says the CVE mentions that name; it does not say the CVE applies to this
device.
"""
import re

MATCHED = "matched"
PRODUCT_MISMATCH = "product_mismatch"
OUT_OF_RANGE = "out_of_range"
NEEDS_CHECK = "needs_check"
NOT_COVERED = "not_covered"

LABEL = {
    MATCHED: "产品与版本均匹配",
    PRODUCT_MISMATCH: "产品身份不匹配",
    OUT_OF_RANGE: "版本范围不匹配",
    NEEDS_CHECK: "适用性待核对",
    NOT_COVERED: "本次数据未覆盖",
}


def version_tuple(value):
    text = str(value or "").strip()
    if not re.fullmatch(r"\d+(?:[._-]\d+)*", text):
        return None
    return tuple(int(part) for part in re.split(r"[._-]", text))


def compare_version(left, right):
    a, b = version_tuple(left), version_tuple(right)
    if a is None or b is None:
        return None
    width = max(len(a), len(b))
    a += (0,) * (width - len(a))
    b += (0,) * (width - len(b))
    return (a > b) - (a < b)


def parse_cpe(cpe):
    """Return vendor/product/version from a CPE 2.3 string."""
    parts = str(cpe or "").split(":")
    if len(parts) < 6 or parts[:2] != ["cpe", "2.3"]:
        return None
    return {"part": parts[2], "vendor": parts[3].lower(),
            "product": parts[4].lower(), "version": parts[5]}


def _product_matches(cpe, context):
    vendor = str(context.get("vendor") or "").lower()
    products = {str(p).lower() for p in context.get("products") or []}
    if vendor and cpe["vendor"] not in {"*", "-", vendor}:
        return False
    if products and cpe["product"] not in {"*", "-"} and cpe["product"] not in products:
        return False
    return True


def _cpe_matches(node):
    matches = []
    for item in node.get("cpeMatch") or []:
        if not item.get("vulnerable"):
            continue
        cpe = parse_cpe(item.get("criteria"))
        if cpe:
            matches.append((item, cpe))
    return matches


def _all_nodes(node_list):
    found = []
    for node in node_list or []:
        found.extend(_cpe_matches(node))
        found.extend(_all_nodes(node.get("children")))
    return found


def evaluate(cve, context):
    """Return (status, reason, evidence)."""
    version = context.get("version") or ""
    records = cve.get("configurations") or []
    all_cpes = []
    for record in records:
        all_cpes.extend(_all_nodes(record.get("nodes")))
    if not all_cpes:
        return NOT_COVERED, "NVD 没有可用的 CPE 产品记录", []
    product_hits = []
    for item, cpe in all_cpes:
        if not _product_matches(cpe, context):
            continue
        product_hits.append((item, cpe))
    if not product_hits:
        return PRODUCT_MISMATCH, "CPE 产品身份与当前设备不匹配", []
    if not version:
        return NEEDS_CHECK, "缺少当前固件版本，无法比较版本区间", product_hits[:3]
    for item, cpe in product_hits:
        cpe_version = cpe.get("version")
        if cpe_version in {"*", "-", ""}:
            # No version in CPE: range fields may still constrain it.
            low = item.get("versionStartIncluding") or item.get("versionStartExcluding")
            high = item.get("versionEndIncluding") or item.get("versionEndExcluding")
            if not low and not high:
                continue
        else:
            cmp = compare_version(version, cpe_version)
            if cmp == 0:
                return MATCHED, f"CPE 版本精确匹配 {cpe_version}", product_hits[:3]
        low = item.get("versionStartIncluding")
        high = item.get("versionEndIncluding")
        low_ex = item.get("versionStartExcluding")
        high_ex = item.get("versionEndExcluding")
        ok = True
        if low:
            cmp = compare_version(version, low)
            ok = ok and (cmp is not None and (cmp > 0 or (cmp == 0 and item.get("versionStartIncluding"))))
        if low_ex:
            cmp = compare_version(version, low_ex)
            ok = ok and (cmp is not None and cmp > 0)
        if high:
            cmp = compare_version(version, high)
            ok = ok and (cmp is not None and (cmp < 0 or (cmp == 0 and item.get("versionEndIncluding"))))
        if high_ex:
            cmp = compare_version(version, high_ex)
            ok = ok and (cmp is not None and cmp < 0)
        if ok and (low or high or low_ex or high_ex):
            return MATCHED, "版本落在 CPE 区间内", product_hits[:3]
    return OUT_OF_RANGE, "产品匹配，但版本不在 CVE 范围内", product_hits[:3]
