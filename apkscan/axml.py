"""
Minimal, dependency-free parsers for Android binary formats:

- Binary XML (AXML), used by AndroidManifest.xml and res/**/*.xml
- String pools, used by AXML and resources.arsc

The parsers are defensive: malformed or deliberately corrupted input
raises AXMLError instead of crashing or looping forever.
"""

import struct

RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

UTF8_FLAG = 1 << 8

TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

# Android framework attribute resource IDs. Obfuscated manifests often
# blank the attribute name strings, so we resolve names by ID first.
ANDROID_ATTR_IDS = {
    0x01010001: "label",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x0101001B: "grantUriPermissions",
    0x01010018: "authorities",
    0x01010027: "scheme",
    0x01010028: "host",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010272: "testOnly",
    0x01010280: "allowBackup",
    0x010104EB: "fullBackupContent",
    0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
    0x010104EE: "autoVerify",
    0x0101063E: "dataExtractionRules",
}

MAX_STRINGS = 2_000_000


class AXMLError(ValueError):
    pass


def _u16(data, off):
    if off + 2 > len(data):
        raise AXMLError("truncated u16")
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    if off + 4 > len(data):
        raise AXMLError("truncated u32")
    return struct.unpack_from("<I", data, off)[0]


def parse_string_pool(data, start):
    """
    Parse a ResStringPool chunk starting at `start`.
    Returns (list_of_strings, chunk_size).
    """
    chunk_type = _u16(data, start)
    header_size = _u16(data, start + 2)
    chunk_size = _u32(data, start + 4)

    if chunk_type != RES_STRING_POOL_TYPE:
        raise AXMLError("not a string pool")
    if chunk_size < header_size or start + chunk_size > len(data):
        raise AXMLError("bad string pool size")

    count = _u32(data, start + 8)
    flags = _u32(data, start + 16)
    strings_start = _u32(data, start + 20)

    if count > MAX_STRINGS:
        raise AXMLError("string pool too large")

    is_utf8 = bool(flags & UTF8_FLAG)
    offsets_base = start + header_size
    data_base = start + strings_start
    end = start + chunk_size

    strings = []
    for i in range(count):
        try:
            rel = _u32(data, offsets_base + i * 4)
            pos = data_base + rel
            if pos >= end:
                strings.append("")
                continue
            if is_utf8:
                strings.append(_read_utf8(data, pos, end))
            else:
                strings.append(_read_utf16(data, pos, end))
        except (AXMLError, struct.error, IndexError):
            strings.append("")

    return strings, chunk_size


def _read_utf8(data, pos, end):
    # character length (1 or 2 bytes), then byte length (1 or 2 bytes)
    n = data[pos]
    pos += 2 if n & 0x80 else 1
    n = data[pos]
    if n & 0x80:
        n = ((n & 0x7F) << 8) | data[pos + 1]
        pos += 2
    else:
        pos += 1
    raw = data[pos:min(pos + n, end)]
    return raw.decode("utf-8", errors="replace")


def _read_utf16(data, pos, end):
    n = _u16(data, pos)
    pos += 2
    if n & 0x8000:
        n = ((n & 0x7FFF) << 16) | _u16(data, pos)
        pos += 2
    raw = data[pos:min(pos + n * 2, end)]
    return raw.decode("utf-16-le", errors="replace")


class Element:
    __slots__ = ("tag", "attrs", "children", "parent", "text")

    def __init__(self, tag, attrs, parent=None):
        self.text = ""
        self.tag = tag
        self.attrs = attrs
        self.children = []
        self.parent = parent

    def get(self, name, default=None):
        return self.attrs.get(name, default)

    def iter(self, tag=None):
        if tag is None or self.tag == tag:
            yield self
        for child in self.children:
            yield from child.iter(tag)

    def find_all(self, tag):
        return [c for c in self.children if c.tag == tag]

    def __repr__(self):
        return f"<Element {self.tag} {self.attrs}>"


def is_axml(data):
    return len(data) >= 8 and _u16(data, 0) == RES_XML_TYPE


def parse_axml(data):
    """
    Parse binary XML into an Element tree. Returns the root Element.

    Attribute values are converted to Python types:
    booleans -> bool, integers -> int, strings -> str,
    references -> "@0x7f..." strings.
    """
    if not is_axml(data):
        raise AXMLError("not binary XML")

    header_size = _u16(data, 2)
    total = min(_u32(data, 4), len(data))
    pos = header_size

    strings = []
    resource_ids = []
    root = None
    current = None
    guard = 0

    while pos + 8 <= total:
        guard += 1
        if guard > 5_000_000:
            raise AXMLError("too many chunks")

        ctype = _u16(data, pos)
        chsize = _u16(data, pos + 2)
        csize = _u32(data, pos + 4)

        if csize < 8 or pos + csize > total:
            raise AXMLError("bad chunk size")

        if ctype == RES_STRING_POOL_TYPE:
            strings, _ = parse_string_pool(data, pos)

        elif ctype == RES_XML_RESOURCE_MAP_TYPE:
            n = (csize - chsize) // 4
            resource_ids = [
                _u32(data, pos + chsize + i * 4) for i in range(n)
            ]

        elif ctype == RES_XML_START_ELEMENT_TYPE:
            ext = pos + chsize
            name_idx = _u32(data, ext + 4)
            attr_start = _u16(data, ext + 8)
            attr_size = _u16(data, ext + 10) or 20
            attr_count = _u16(data, ext + 12)

            tag = _str(strings, name_idx)
            attrs = {}
            apos = ext + attr_start
            for _ in range(attr_count):
                if apos + 20 > pos + csize:
                    break
                a_name = _u32(data, apos + 4)
                a_raw = _u32(data, apos + 8)
                a_type = data[apos + 15]
                a_data = _u32(data, apos + 16)

                name = ""
                if a_name < len(resource_ids):
                    name = ANDROID_ATTR_IDS.get(resource_ids[a_name], "")
                if not name:
                    name = _str(strings, a_name)
                if name:
                    attrs[name] = _value(strings, a_raw, a_type, a_data)
                apos += attr_size

            el = Element(tag, attrs, current)
            if current is None:
                if root is None:
                    root = el
            else:
                current.children.append(el)
            current = el

        elif ctype == RES_XML_CDATA_TYPE:
            if current is not None:
                current.text += _str(strings, _u32(data, pos + chsize))

        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if current is not None:
                current = current.parent

        pos += csize

    if root is None:
        raise AXMLError("no root element")
    return root


def _str(strings, idx):
    if idx == 0xFFFFFFFF or idx >= len(strings):
        return ""
    return strings[idx]


def _value(strings, raw, vtype, vdata):
    if raw != 0xFFFFFFFF and raw < len(strings):
        return strings[raw]
    if vtype == TYPE_INT_BOOLEAN:
        return vdata != 0
    if vtype in (TYPE_INT_DEC, TYPE_INT_HEX):
        return vdata if vdata < 0x80000000 else vdata - 0x100000000
    if vtype == TYPE_STRING:
        return _str(strings, vdata)
    if vtype == TYPE_REFERENCE:
        return f"@0x{vdata:08x}"
    if vtype == TYPE_NULL:
        return None
    return vdata


def axml_strings(data):
    """Return the string pool of a binary XML file (for secret scanning)."""
    if not is_axml(data):
        return []
    header_size = _u16(data, 2)
    if _u16(data, header_size) != RES_STRING_POOL_TYPE:
        return []
    strings, _ = parse_string_pool(data, header_size)
    return strings


def arsc_strings(data):
    """
    Return the global value string pool of resources.arsc.
    This contains every string resource (e.g. values/strings.xml).
    """
    if len(data) < 12 or _u16(data, 0) != RES_TABLE_TYPE:
        raise AXMLError("not a resource table")
    header_size = _u16(data, 2)
    strings, _ = parse_string_pool(data, header_size)
    return strings
