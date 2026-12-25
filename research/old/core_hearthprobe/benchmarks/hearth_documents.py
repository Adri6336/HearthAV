#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Check inert synthetic office and media files in a trusted HearthAV source tree.

Use --partition discovery or holdout. The default signature adapter checks
descriptor bytes only. --signatures explicitly runs the worker from --source.
No user files, live monitoring, active document content or network requests.
"""
import argparse
from collections import Counter
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import posixpath
import struct
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib


# Fixed content, independent of scanner decisions. Text contains no markup.
# Each project specifies paragraphs, sheets, slides, PDF pages and raster width.
PROJECTS = {
    "discovery": [
        ("Garden survey", "München", "Visitors counted the spring flowers", 3, 1, 2, 1, 80),
        ("Library hours", "Montréal", "Readers requested a quiet room", 9, 2, 5, 2, 168),
        ("Bicycle counts", "東京", "Families cycled beside the river", 20, 5, 11, 4, 320),
        ("Gallery visitors", "Αθήνα", "Guests viewed the new paintings", 45, 8, 22, 7, 512),
    ],
    "holdout": [
        ("Music evenings", "Kraków", "Neighbours enjoyed the local choir", 5, 2, 3, 2, 96),
        ("Museum hours", "الرباط", "Students toured the history rooms", 12, 4, 7, 3, 192),
        ("Café menu", "São Paulo", "Diners chose soup and fresh bread", 30, 7, 15, 5, 384),
        ("School calendar", "台北", "Classes prepared the science fair", 60, 12, 25, 8, 640),
    ],
    # Frozen after the first two partitions revealed the inventory limit.
    # Presentations cross the proposed 64-entry bound in the last project.
    "replication": [
        ("Trail maps", "Zürich", "The club drew maps of the valley", 7, 3, 12, 4, 120),
        ("Concert dates", "İzmir", "Players chose the first programme", 17, 6, 19, 6, 244),
        ("Book reviews", "서울", "The class selected a short novel", 37, 9, 27, 9, 420),
        ("River birds", "Québec", "Visitors took notes at the lake", 51, 14, 28, 11, 556),
    ],
}
FORMATS = {"odt": 0, "docx": 0, "ods": 1, "xlsx": 1, "odp": 2, "pptx": 2,
           "pdf": 3, "png": 4, "bmp": 4}
XML = '<?xml version="1.0" encoding="UTF-8"?>'
OD = "urn:oasis:names:tc:opendocument:xmlns:"
OD_MIME = {ext: "application/vnd.oasis.opendocument." + kind
           for ext, kind in (("odt", "text"), ("ods", "spreadsheet"), ("odp", "presentation"))}
OO = "http://schemas.openxmlformats.org/"
R = OO + "officeDocument/2006/relationships"
P = OO + "presentationml/2006/main"
A = OO + "drawingml/2006/main"
S = OO + "spreadsheetml/2006/main"
W = OO + "wordprocessingml/2006/main"


def require(condition, problem):
    if not condition:
        raise ValueError(problem)


def xml_zip(parts):
    """Stable member order and time, no user or environment metadata."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, text in parts.items():
            if name == "mimetype":
                archive.writestr(zipfile.ZipInfo(name), text)
            else:
                archive.writestr(zipfile.ZipInfo(name), XML + text, compress_type=zipfile.ZIP_DEFLATED)
    return out.getvalue()


def values(place, sheet):
    return [(f"{place} · Day {i}", sheet * 10 + i) for i in range(1, 8)]


def odf(ext, title, place, sentence, count):
    namespaces = {"office": "office", "style": "style", "fo": "xsl-fo-compatible", "text": "text",
                  "table": "table", "draw": "drawing", "svg": "svg-compatible"}
    xmlns = " ".join(f'xmlns:{k}="{OD}{v}:1.0"' for k, v in namespaces.items())
    if ext == "odt":
        rows = "".join(f"<text:p>{sentence} in {place}. Week {i}.</text:p>" for i in range(1, count + 1))
        body = f'<office:text><text:h text:outline-level="1">{title}</text:h>{rows}</office:text>'
    elif ext == "ods":
        pages = []
        for i in range(1, count + 1):
            rows = "".join(
                '<table:table-row><table:table-cell office:value-type="string">'
                f'<text:p>{label}</text:p></table:table-cell>'
                f'<table:table-cell office:value-type="float" office:value="{amount}">'
                f'<text:p>{amount}</text:p></table:table-cell></table:table-row>'
                for label, amount in values(place, i))
            pages.append(f'<table:table table:name="Week {i}"><table:table-column '
                         f'table:number-columns-repeated="2"/>{rows}</table:table>')
        body = "<office:spreadsheet>" + "".join(pages) + "</office:spreadsheet>"
    else:
        slides = "".join(
            f'<draw:page draw:name="Slide {i}" draw:master-page-name="Default">'
            '<draw:frame draw:name="Notes" svg:x="2cm" svg:y="3cm" svg:width="22cm" svg:height="8cm">'
            f'<draw:text-box><text:p>{title} · {i}</text:p><text:p>{sentence} in {place}.</text:p>'
            '</draw:text-box></draw:frame></draw:page>' for i in range(1, count + 1))
        body = f"<office:presentation>{slides}</office:presentation>"
    mime = OD_MIME[ext]
    layout = ('<office:automatic-styles><style:page-layout style:name="Slide">'
              '<style:page-layout-properties fo:page-width="28cm" fo:page-height="21cm" '
              'style:print-orientation="landscape"/></style:page-layout></office:automatic-styles>'
              '<office:master-styles><style:master-page style:name="Default" '
              'style:page-layout-name="Slide"/></office:master-styles>') if ext == "odp" else ""
    manifest = "".join(f'<manifest:file-entry manifest:full-path="{name}" manifest:media-type="text/xml"/>'
                       for name in ("content.xml", "styles.xml"))
    return xml_zip({
        "mimetype": mime,
        "content.xml": (f'<office:document-content {xmlns} office:version="1.2">'
                        f'<office:body>{body}</office:body></office:document-content>'),
        "styles.xml": f'<office:document-styles {xmlns} office:version="1.2">{layout}</office:document-styles>',
        "META-INF/manifest.xml": (
            f'<manifest:manifest xmlns:manifest="{OD}manifest:1.0" manifest:version="1.2">'
            f'<manifest:file-entry manifest:full-path="/" manifest:media-type="{mime}" manifest:version="1.2"/>'
            f'{manifest}</manifest:manifest>'),
    })


def relationships(entries):
    links = "".join(f'<Relationship Id="rId{i}" Type="{R}/{kind}" Target="{target}"/>'
                    for i, (kind, target) in enumerate(entries, 1))
    return f'<Relationships xmlns="{OO}package/2006/relationships">{links}</Relationships>'


def theme():
    palette = zip(("dk1", "lt1", "dk2", "lt2", "accent1", "accent2", "accent3", "accent4",
                   "accent5", "accent6", "hlink", "folHlink"),
                  ("000000", "FFFFFF", "223344", "EEEEEE", "446688", "668844",
                   "885544", "445588", "224466", "886622", "0000FF", "882266"))
    colors = "".join(f'<a:{key}><a:srgbClr val="{rgb}"/></a:{key}>' for key, rgb in palette)
    fonts = "".join(f'<a:{family}Font><a:latin typeface="Liberation Sans"/><a:ea typeface=""/>'
                    f'<a:cs typeface=""/></a:{family}Font>' for family in ("major", "minor"))
    fill = '<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>'
    lines = "".join(f'<a:ln w="{i*12700}">{fill}</a:ln>' for i in range(1, 4))
    effects = '<a:effectStyle><a:effectLst/></a:effectStyle>' * 3
    return (f'<a:theme xmlns:a="{A}" name="Notes"><a:themeElements>'
            f'<a:clrScheme name="Notes">{colors}</a:clrScheme><a:fontScheme name="Notes">{fonts}</a:fontScheme>'
            f'<a:fmtScheme name="Notes"><a:fillStyleLst>{fill*3}</a:fillStyleLst>'
            f'<a:lnStyleLst>{lines}</a:lnStyleLst><a:effectStyleLst>{effects}</a:effectStyleLst>'
            f'<a:bgFillStyleLst>{fill*3}</a:bgFillStyleLst></a:fmtScheme></a:themeElements></a:theme>')


def presentation(add, parts, title, place, sentence, count):
    ns = f'xmlns:p="{P}" xmlns:a="{A}" xmlns:r="{R}"'
    group = ('<p:nvGrpSpPr><p:cNvPr id="1" name="Group"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
             '<p:grpSpPr/>')
    blank = f'<p:cSld><p:spTree>{group}</p:spTree></p:cSld>'
    ids = "".join(f'<p:sldId id="{255+i}" r:id="rId{i+1}"/>' for i in range(1, count+1))
    add("ppt/presentation.xml", "presentationml.presentation.main",
        f'<p:presentation {ns}><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/>'
        f'</p:sldMasterIdLst><p:sldIdLst>{ids}</p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/>'
        '<p:notesSz cx="6858000" cy="9144000"/></p:presentation>')
    parts["ppt/_rels/presentation.xml.rels"] = relationships(
        [("slideMaster", "slideMasters/slideMaster1.xml")] +
        [("slide", f"slides/slide{i}.xml") for i in range(1, count + 1)])
    add("ppt/theme/theme1.xml", "theme", theme())
    add("ppt/slideMasters/slideMaster1.xml", "presentationml.slideMaster",
        f'<p:sldMaster {ns}>{blank}<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" '
        'accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" '
        'accent6="accent6" hlink="hlink" folHlink="folHlink"/><p:sldLayoutIdLst>'
        '<p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst></p:sldMaster>')
    parts["ppt/slideMasters/_rels/slideMaster1.xml.rels"] = relationships(
        [("slideLayout", "../slideLayouts/slideLayout1.xml"), ("theme", "../theme/theme1.xml")])
    add("ppt/slideLayouts/slideLayout1.xml", "presentationml.slideLayout",
        f'<p:sldLayout {ns} type="blank" preserve="1">{blank}</p:sldLayout>')
    parts["ppt/slideLayouts/_rels/slideLayout1.xml.rels"] = relationships(
        [("slideMaster", "../slideMasters/slideMaster1.xml")])
    for i in range(1, count + 1):
        text = "".join(f'<a:p><a:r><a:rPr sz="2100"/><a:t>{line}</a:t></a:r></a:p>'
                       for line in (f"{title} · {i}", f"{sentence} in {place}."))
        add(f"ppt/slides/slide{i}.xml", "presentationml.slide",
            f'<p:sld {ns}><p:cSld><p:spTree>{group}<p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/>'
            '<p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm><a:off x="500000" y="800000"/>'
            '<a:ext cx="8100000" cy="4000000"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/>'
            '</a:prstGeom><a:noFill/></p:spPr><p:txBody><a:bodyPr/><a:lstStyle/>'
            f'{text}</p:txBody></p:sp></p:spTree></p:cSld></p:sld>')
        parts[f"ppt/slides/_rels/slide{i}.xml.rels"] = relationships(
            [("slideLayout", "../slideLayouts/slideLayout1.xml")])


def ooxml(ext, title, place, sentence, count):
    main = {"docx": "word/document.xml", "xlsx": "xl/workbook.xml", "pptx": "ppt/presentation.xml"}[ext]
    parts = {"_rels/.rels": relationships([("officeDocument", main)])}
    types = []

    def add(path, kind, xml):
        parts[path] = xml
        mime = f"application/vnd.openxmlformats-officedocument.{kind}+xml"
        types.append(f'<Override PartName="/{path}" ContentType="{mime}"/>')

    if ext == "docx":
        lines = [title] + [f"{sentence} in {place}. Week {i}." for i in range(1, count + 1)]
        rows = "".join(f'<w:p><w:r><w:t>{line}</w:t></w:r></w:p>' for line in lines)
        add(main, "wordprocessingml.document.main",
            f'<w:document xmlns:w="{W}"><w:body>{rows}</w:body></w:document>')
    elif ext == "xlsx":
        links = []
        sheets = []
        for i in range(1, count + 1):
            sheets.append(f'<sheet name="Week {i}" sheetId="{i}" r:id="rId{i}"/>')
            links.append(("worksheet", f"worksheets/sheet{i}.xml"))
            rows = "".join(
                f'<row r="{j}"><c r="A{j}" t="inlineStr"><is><t>{label}</t></is></c>'
                f'<c r="B{j}"><v>{amount}</v></c></row>'
                for j, (label, amount) in enumerate(values(place, i), 1))
            add(f"xl/worksheets/sheet{i}.xml", "spreadsheetml.worksheet",
                f'<worksheet xmlns="{S}"><sheetData>{rows}</sheetData></worksheet>')
        add(main, "spreadsheetml.sheet.main",
            f'<workbook xmlns="{S}" xmlns:r="{R}"><sheets>{"".join(sheets)}</sheets></workbook>')
        parts["xl/_rels/workbook.xml.rels"] = relationships(links)
    else:
        presentation(add, parts, title, place, sentence, count)
    parts["[Content_Types].xml"] = (
        f'<Types xmlns="{OO}package/2006/content-types"><Default Extension="rels" '
        'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        f'<Default Extension="xml" ContentType="application/xml"/>{"".join(types)}</Types>')
    return xml_zip(parts)


def pdf(title, sentence, count):
    pages = " ".join(f"{i*2+4} 0 R" for i in range(count))
    objects = ["<< /Type /Catalog /Pages 2 0 R >>",
               f"<< /Type /Pages /Count {count} /Kids [{pages}] >>",
               "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"]
    for i in range(count):
        text = (f"BT /F1 18 Tf 60 750 Td ({title} - Page {i+1}) Tj "
                f"0 -42 Td /F1 12 Tf ({sentence}.) Tj ET\n")
        objects.append("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                       f"/Resources << /Font << /F1 3 0 R >> >> /Contents {i*2+5} 0 R >>")
        objects.append(f"<< /Length {len(text.encode('cp1252'))} >>\nstream\n{text}endstream")
    body = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, obj in enumerate(objects, 1):
        offsets.append(len(body))
        body.extend(f"{number} 0 obj\n{obj}\nendobj\n".encode("cp1252"))
    xref = len(body)
    body.extend(f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode())
    for pos in offsets:
        body.extend(f"{pos:010d} 00000 n \n".encode())
    body.extend(f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return bytes(body)


def image(ext, width):
    """Three-channel color gradients with regular bands."""
    height = width * 3 // 4
    horizontal = bytes(i * 220 // width for i in range(width))
    lines = []
    for y in range(height):
        row = bytearray(width*3)
        row[0::3] = horizontal
        row[1::3] = bytes([y*220//height]) * width
        row[2::3] = bytes([128 if (y//12) % 2 else 190]) * width
        lines.append(bytes(row))
    if ext == "bmp":
        # Every generated width is divisible by four. BMP stores bottom-up BGR.
        pixels = bytearray(b"".join(reversed(lines)))
        pixels[0::3], pixels[2::3] = pixels[2::3], pixels[0::3]
        header = struct.pack("<2sIHHIIIIHHIIIIII", b"BM", 54+len(pixels), 0, 0, 54, 40, width, height,
                             1, 24, 0, len(pixels), 2835, 2835, 0, 0)
        return header + pixels

    def chunk(kind, payload):
        return (struct.pack(">I", len(payload)) + kind + payload
                + struct.pack(">I", zlib.crc32(kind + payload)))

    raster = zlib.compress(b"".join(b"\x00" + row for row in lines))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", raster) + chunk(b"IEND", b""))


def check_office(ext, data, count):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
        require(len(names) == len(set(names)) and archive.testzip() is None, "ZIP name or CRC problem")
        roots = {name: ET.fromstring(archive.read(name)) for name in names if name != "mimetype"}
        if ext in OD_MIME:
            first = archive.infolist()[0]
            require(first.filename == "mimetype" and first.compress_type == zipfile.ZIP_STORED
                    and archive.read(first).decode() == OD_MIME[ext], "ODF media type")
            manifest = roots["META-INF/manifest.xml"]
            entries = {item.get(f"{{{OD}manifest:1.0}}full-path") for item in manifest}
            require(entries == {"/", "content.xml", "styles.xml"}, "Incomplete ODF manifest")
            tag = {"odt": "p", "ods": "table", "odp": "page"}[ext]
            require(len(roots["content.xml"].findall(".//{*}" + tag)) == count, "ODF item count")
            return
        overrides = {item.get("PartName")[1:] for item in roots["[Content_Types].xml"]
                     if item.get("PartName")}
        require(overrides == {name for name in names if name.endswith(".xml")} - {"[Content_Types].xml"},
                "Unlisted office part")
        for name, root in roots.items():
            if name.endswith(".rels"):
                directory = posixpath.dirname(posixpath.dirname(name))
                for rel in root:
                    target = posixpath.normpath(posixpath.join(directory, rel.get("Target")))
                    require(rel.get("TargetMode", "Internal") == "Internal" and target in overrides,
                            "Invalid document relationship")
        if ext == "docx":
            require(len(roots["word/document.xml"].findall(".//{*}p")) == count + 1, "Paragraph count")
        elif ext == "xlsx":
            require(len(roots["xl/workbook.xml"].findall(".//{*}sheet")) == count, "Worksheet count")
            for i in range(1, count + 1):
                sheet = roots[f"xl/worksheets/sheet{i}.xml"]
                require(len(sheet.findall(".//{*}row")) == 7, "Worksheet rows")
        else:
            require(len(roots["ppt/presentation.xml"].findall(".//{*}sldId")) == count, "Slide count")
            for i in range(1, count + 1):
                slide = roots[f"ppt/slides/slide{i}.xml"]
                require(len(slide.findall(".//{*}t")) == 2, "Slide contents")


def check_media(ext, data, size):
    if ext == "pdf":
        index = int(data.split(b"startxref\n")[1].splitlines()[0])
        lines = data[index:].splitlines()
        require(lines[0] == b"xref" and int(lines[1].split()[1]) == 4 + size*2
                and data.count(b"/Type /Page ") == size and data.endswith(b"%%EOF\n"), "PDF page index")
        for i in range(1, 4 + size*2):
            require(data.startswith(f"{i} 0 obj\n".encode(), int(lines[2+i][:10])), "PDF object offset")
        return
    height = size*3//4
    if ext == "png":
        require(data.startswith(b"\x89PNG\r\n\x1a\n"), "PNG signature")
        pos, chunks = 8, {}
        while pos < len(data):
            n, kind = struct.unpack_from(">I4s", data, pos)
            end = pos + 8 + n
            require(struct.unpack_from(">I", data, end)[0] == zlib.crc32(data[pos+4:end]), "PNG checksum")
            chunks[kind] = data[pos+8:end]
            pos = end + 4
        pixels = zlib.decompress(chunks[b"IDAT"])
        require(struct.unpack_from(">II", chunks[b"IHDR"]) == (size, height)
                and chunks[b"IEND"] == b"" and len(pixels) == height*(1+3*size), "PNG dimensions")
    else:
        require(data[:2] == b"BM" and struct.unpack_from("<II", data, 18) == (size, height)
                and len(data) == 54 + 3*size*height, "BMP dimensions")
    for x, y in ((0, 0), (size//2, height//2), (size-1, height-1)):
        if ext == "png":
            pos = y*(3*size+1) + 1 + x*3
            rgb = pixels[pos:pos+3]
        else:
            pos = 54 + ((height-1-y)*size+x)*3
            rgb = data[pos:pos+3][::-1]
        require(tuple(rgb) == (x*220//size, y*220//height, 128 if (y//12) % 2 else 190), "Pixel sample")


def fixtures(partition):
    """Yield validated name, bytes and unit count in fixed project order."""
    for title, place, sentence, *sizes in PROJECTS[partition]:
        for ext, index in FORMATS.items():
            size = sizes[index]
            if ext in OD_MIME or ext.endswith("x"):
                generator = odf if ext in OD_MIME else ooxml
                data = generator(ext, title, place, sentence, size)
                check_office(ext, data, size)
            else:
                data = pdf(title, sentence, size) if ext == "pdf" else image(ext, size)
                check_media(ext, data, size)
            yield f"{place} · {title}.{ext}", data, size


def digest(items):
    check = hashlib.sha256()
    for name, data in items:
        check.update(name.encode("utf-8") + b"\0" + hashlib.sha256(data).digest())
    return check.hexdigest()


class Reader:
    """Verify the file at both policy callbacks. Only the explicit worker supplies a verdict."""
    def __init__(self, data, worker):
        self.data = data
        self.worker = worker
        self.calls = self.observations = 0

    def scan(self, fd):
        self.calls += 1
        require(os.pread(fd, len(self.data) + 1, 0) == self.data, "Descriptor bytes disagree")
        return self.worker.scan(fd) if self.worker is not None else None

    def observe(self, path, head, st, clean):
        self.observations += 1
        require(st.st_size == len(self.data) and head and self.data.startswith(head), "Policy sample mismatch")


def run_pass(scanner, paths, worker):
    outcomes = {}
    elapsed = Counter()
    adapters = observations = 0
    for path, data, units in paths:
        reader = Reader(data, worker)
        start = time.perf_counter_ns()
        findings, sha, tag = scanner.inspect_file(path, reader, reader.observe)
        ext = path.suffix[1:]
        elapsed[ext] += time.perf_counter_ns() - start
        adapters += reader.calls
        observations += reader.observations
        require(reader.calls == reader.observations == 1, "Incomplete callback sequence")
        require(tag == scanner.stamp(path.stat()) and path.read_bytes() == data, "File identity changed")
        if sha:
            require(sha == hashlib.sha256(data).hexdigest(), "Unexpected file digest")
        outcomes[ext, units] = (tuple(findings), scanner.incomplete(findings))
    require(len(outcomes) == len(PROJECTS["discovery"]) * len(FORMATS), "Incomplete policy pass")
    return outcomes, dict(files=len(outcomes), adapters=adapters, observations=observations,
                          signature_calls=adapters if worker is not None else 0,
                          wall_ms=round(sum(elapsed.values())/1e6, 3),
                          by_format_ms={k: round(v/1e6, 3) for k, v in sorted(elapsed.items())})


def summarize(inspection, outcomes):
    counts = Counter({k: 0 for k in ("complete_no_findings", "review", "match", "limit", "error", "gap")})
    affected = {}
    for (ext, units), (findings, gap) in sorted(outcomes.items()):
        counts["complete_no_findings"] += not findings and not gap
        counts["gap"] += gap
        counts.update({level for level, _ in findings})
        for level, reason in set(findings):
            rule = inspection.SIGNALS.get(reason)
            if rule is None:
                # Preserve category without exporting raw reason text or signature names.
                rule = ("signature." if reason.startswith("ClamAV") else "other.") + level
            group = affected.setdefault(f"{level}/{rule}", {}).setdefault(ext, [])
            if units not in group:
                group.append(units)
    return dict(file_counts=dict(counts), affected_units=affected)


def measure(source, cases, folder, signatures):
    sys.path.insert(0, str(source))
    import scanner
    import inspection

    require(Path(scanner.__file__).resolve().parent == source, "Unexpected policy source")
    modules = sorted([source/"scanner.py", source/"inspection.py", *source.glob("hearthprobe*.py")])
    result = {"policy_sha256": digest((p.name, p.read_bytes()) for p in modules),
              "signatures": "staged" if signatures else "stub"}
    paths = []
    for name, data, units in cases:
        path = folder/os.fsdecode(name.encode("utf-8"))
        with path.open("xb") as output:
            output.write(data)
        paths.append((path, data, units))
    start = time.perf_counter_ns()
    scanner._load_probe()
    if signatures:
        result["worker_sha256"] = hashlib.sha256((source/"hearth-engine").read_bytes()).hexdigest()
    with (scanner.Engine() if signatures else contextlib.nullcontext()) as worker:
        result["setup_ms"] = round((time.perf_counter_ns()-start)/1e6, 3)
        if signatures:
            result["worker"] = worker.info
            result["definitions_current"] = scanner.current_definitions(worker.info["db_time"])
        first, forward = run_pass(scanner, paths, worker)
        second, backward = run_pass(scanner, reversed(paths), worker)
        result.update(summarize(inspection, first))
        result.update(passes=[forward, backward], disagreements=sum(first[k] != second[k] for k in first))
        if first != second:
            result["reverse"] = summarize(inspection, second)
        if signatures:
            require(worker.db == scanner.database_stamp(), "Definition files changed during study")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--partition", choices=tuple(PROJECTS), required=True)
    parser.add_argument("--source", type=Path, help="Trusted HearthAV directory or repository root")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--signatures", action="store_true", help="Run the explicitly selected staged worker")
    mode.add_argument("--validate-only", action="store_true", help="Build and verify inputs without scoring")
    args = parser.parse_args()
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        parser.error("Run as an ordinary unprivileged account.")
    if args.signatures and args.source is None:
        parser.error("Select a trusted stage with --source.")
    os.umask(0o077)
    cases = list(fixtures(args.partition))
    expected = len(PROJECTS[args.partition]) * len(FORMATS)
    require(len(cases) == len({hashlib.sha256(b).digest() for _, b, _ in cases}) == expected,
            "Missing or duplicate fixture")
    result = dict(partition=args.partition, label="benign", files=expected, bytes=sum(len(b) for _, b, _ in cases),
                  corpus_sha256=digest((name, data) for name, data, _ in cases),
                  python=sys.version.split()[0], zlib=zlib.ZLIB_RUNTIME_VERSION)
    if not args.validate_only:
        source = args.source or Path(__file__).resolve().parents[2] / "HearthAV"
        if (source/"HearthAV"/"scanner.py").is_file():
            source = source/"HearthAV"
        source = source.resolve(strict=True)
        require((source/"scanner.py").is_file(), "No scanner found in selected source")
        with tempfile.TemporaryDirectory(prefix="hearth-documents-") as home:
            os.environ.update(HOME=home, XDG_CACHE_HOME=home, XDG_CONFIG_HOME=home, XDG_STATE_HOME=home)
            result.update(measure(source, cases, Path(home), args.signatures))
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
