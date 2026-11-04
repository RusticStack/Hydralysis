"""Reads for any PE you own. 32-bit and 64-bit.

The header line is the build. Quote it with every address.
Nothing in here knows which game the file came from.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from pathlib import Path

from hydralysis import _mode

_CAPSTONE = None
_PEFILE = None


def capstone():
    """capstone, imported the first time something disassembles.

    Both C extensions below are only needed by a PE read, but `hydralysis.api` (and with it `hydralysis mcp`, the
    CLI and every `hydralysis call`) imports this module: importing them here cost 7.7 MB of private commit and
    ~0.09 s of CPU in every process, including an agent that only ever queries the engine. Imported on demand they
    cost nothing until the first PE tool runs; the object returned is the module itself (`import capstone`)."""
    global _CAPSTONE
    if _CAPSTONE is None:
        import capstone as module
        _CAPSTONE = module
    return _CAPSTONE


def pefile():
    """pefile, imported the first time a PE is parsed (see `capstone` above: 2.0 MB of private commit)."""
    global _PEFILE
    if _PEFILE is None:
        import pefile as module
        _PEFILE = module
    return _PEFILE


_PRINTABLE = set(range(32, 127))

# The agent-facing lines of the PE tools. rust/crates/hy-query/src/tools.rs and native/hydralysis-mcp/src/pe.rs carry the same
# text; tests/test_mcp_native.py and tests/test_agent_surface.py compare the three.
LIMIT_REACHED = "[limit reached; results may be incomplete]"
CALLERS_EMPTY = "next: this matches direct E8/E9 only; for calls through a pointer or import slot use xrefs, or ghidra_query action=xrefs"
XREFS_EMPTY = "next: this scans executable sections only; ghidra_query action=xrefs gives analysed references, including from data"
STRINGS_EMPTY = "next: regex is case-sensitive ((?i) ignores case); packed or runtime-built text is not in the file; min_length lowers the 4-character floor"
NO_PDATA_HINT = "; leaf functions have no pdata row: disasm reads it, ghidra_query action=function gives analysed bounds"

# rip-relative operands (modrm & 0xC7 == 5) of the one-byte opcodes xrefs recognises, with the immediate bytes that follow the
# displacement. FF covers call/jmp through an import slot, which is how x64 code reaches a DLL. Two-byte 0F opcodes carry none.
_RIP_OPCODES = {
    0x01: 0, 0x03: 0, 0x09: 0, 0x0B: 0, 0x21: 0, 0x23: 0, 0x29: 0, 0x2B: 0, 0x31: 0, 0x33: 0, 0x38: 0, 0x39: 0, 0x3A: 0, 0x3B: 0,
    0x63: 0, 0x84: 0, 0x85: 0, 0x87: 0, 0x88: 0, 0x89: 0, 0x8A: 0, 0x8B: 0, 0x8D: 0, 0xFE: 0, 0xFF: 0,
    0x80: 1, 0x83: 1, 0xC6: 1, 0x6B: 1, 0x69: 4, 0x81: 4, 0xC7: 4,
}


def truncated_line(cursor: int, limit: int) -> str:
    """The last line of a page with more behind it; pass next_cursor back as `cursor` with the same arguments."""
    return "%s truncated=true next_cursor=%d" % (LIMIT_REACHED, cursor + limit)


def _rip_operand(raw: bytes, modrm: int) -> tuple[int, int] | None:
    """(instruction start, immediate bytes) of the rip-relative operand whose modrm byte is at MODRM, or None."""
    if modrm >= 2 and raw[modrm - 2] == 0x0F:
        start, immediate = modrm - 2, 0
    elif modrm >= 1 and raw[modrm - 1] in _RIP_OPCODES:
        start, immediate = modrm - 1, _RIP_OPCODES[raw[modrm - 1]]
    else:
        return None
    if start > 0 and 0x40 <= raw[start - 1] <= 0x4F:
        start -= 1
    if start > 0 and raw[start - 1] in (0x66, 0xF2, 0xF3):
        start -= 1
    return start, immediate


class Image:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self.pe = pefile().PE(data=self.data, fast_load=True)
        self.base = int(self.pe.OPTIONAL_HEADER.ImageBase)
        self.machine = int(self.pe.FILE_HEADER.Machine)
        self.bits = 32 if self.pe.OPTIONAL_HEADER.Magic == 0x10B else 64
        self._fingerprint = None
        self.sections = []
        for section in self.pe.sections:
            name = section.Name.rstrip(b"\0").decode("utf-8", "replace")
            self.sections.append(section)
            if name == ".text":
                self.text = section
        if not self.sections:
            raise ValueError("PE has no sections")
        if not hasattr(self, "text"):
            self.text = self.pe.sections[0]

    def fingerprint(self) -> dict:
        if self._fingerprint is not None:
            return dict(self._fingerprint)
        info = {
            "exe": self.path.name,
            "size": len(self.data),
            "timeDateStamp": hex(self.pe.FILE_HEADER.TimeDateStamp),
            "sha256": hashlib.sha256(self.data).hexdigest(),
            "image_base": hex(self.base),
            "machine": hex(self.machine),
            "bits": self.bits,
            "entry_point_rva": hex(self.pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        }
        version = _file_version(self.pe)
        if version:
            info["file_version"] = version
        warnings = []
        entry = self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
        entry_section = None
        for section in self.sections:
            name = section.Name.rstrip(b"\0").decode("utf-8", "replace")
            if section.VirtualAddress <= entry < section.VirtualAddress + max(section.Misc_VirtualSize, section.SizeOfRawData):
                entry_section = section
                info["entry_point_section"] = name
            if name.lower() in (".bind", "upx0", "upx1", "upx2", ".aspack", ".adata", ".vmp0", ".vmp1", ".themida"):
                warnings.append("section %s is a known wrapper/packer indicator" % name)
        if entry_section is None:
            warnings.append("entry point is outside the section table")
        else:
            if not entry_section.Characteristics & 0x20000000:
                warnings.append("entry point is in a non-executable section")
            raw = self._section_data(entry_section)[:65536]
            if raw:
                entropy = -sum((count / len(raw)) * math.log2(count / len(raw)) for count in Counter(raw).values())
                if entropy >= 7.5:
                    warnings.append("entry section entropy %.2f bits/byte in first %d raw bytes; compressed/encrypted data is possible" % (entropy, len(raw)))
        info["analysis_warnings"] = warnings
        info["packing_status"] = "suspected; indicators are not proof" if warnings else "no obvious indicators; not proof of unpacked code"
        self._fingerprint = info
        return dict(info)

    def header(self) -> str:
        info = self.fingerprint()
        extra = ""
        if "file_version" in info:
            extra += " version " + info["file_version"]
        line = "# exe %s size %d tds %s sha256 %s%s" % (
            info["exe"],
            info["size"],
            info["timeDateStamp"],
            info["sha256"],
            extra,
        )
        line += "\n# bits %d image_base %s entry_rva %s" % (info["bits"], info["image_base"], info["entry_point_rva"])
        if getattr(self, "_address_resolution", None):
            import json
            line += "\n# address map evidence: " + json.dumps(self._address_resolution, ensure_ascii=False)
        if info["analysis_warnings"]:
            line += "\n# CAUTION: possible packed/wrapped or unusual image: " + "; ".join(info["analysis_warnings"])
            line += ". Verify the analysed project's executable SHA-256 before trusting decompiler text."
        return line

    def rva_to_offset(self, rva: int) -> int | None:
        for section in self.sections:
            start = section.VirtualAddress
            size = section.SizeOfRawData
            if start <= rva < start + size:
                offset = rva - start + section.PointerToRawData
                return offset if 0 <= offset < len(self.data) else None
        return None

    def _available(self, rva: int) -> int:
        for section in self.sections:
            relative = rva - section.VirtualAddress
            if 0 <= relative < section.SizeOfRawData:
                return max(0, min(section.SizeOfRawData - relative, len(self.data) - section.PointerToRawData - relative))
        return 0

    def _section_data(self, section) -> bytes:
        start = section.PointerToRawData
        return self.data[start : start + section.SizeOfRawData]

    def _decoder(self):
        if self.machine not in (0x14C, 0x8664):
            raise ValueError("instruction decoding supports x86/x64 only; PE machine is %#x" % self.machine)
        cs = capstone()
        mode = cs.CS_MODE_32 if self.bits == 32 else cs.CS_MODE_64
        return cs.Cs(cs.CS_ARCH_X86, mode)

    def _relocations(self) -> list[tuple[int, int]]:
        """Every base relocation as (rva, width), sorted; parsed once."""
        if getattr(self, "_relocs", None) is None:
            self.pe.parse_data_directories(directories=[pefile().DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
            found = []
            for block in getattr(self.pe, "DIRECTORY_ENTRY_BASERELOC", []) or []:
                for entry in block.entries:
                    if entry.type == 3:      # IMAGE_REL_BASED_HIGHLOW
                        found.append((entry.rva, 4))
                    elif entry.type == 10:   # IMAGE_REL_BASED_DIR64
                        found.append((entry.rva, 8))
            self._relocs = sorted(found)
        return self._relocs

    def loaded_bytes(self, rva: int, size: int, load_base: int) -> bytes:
        """The file's bytes as the loader leaves them at load_base: base relocations applied.

        A relocatable image loaded away from its preferred base has every absolute address in
        its code rewritten (32-bit code above all), so a live comparison against the raw file
        would call those fixups patches.
        """
        import bisect
        delta = load_base - self.base
        data = bytearray(self.read_rva(rva, size))
        if not delta:
            return bytes(data)
        relocations = self._relocations()
        start = bisect.bisect_left(relocations, (rva - 8, 0))
        for at, width in relocations[start:]:
            if at >= rva + size:
                break
            if at + width <= rva:
                continue
            word = bytearray(self.read_rva(at, width))
            value = (int.from_bytes(word, "little") + delta) % (1 << (8 * width))
            fixed = value.to_bytes(width, "little")
            for index in range(width):
                if rva <= at + index < rva + size:
                    data[at + index - rva] = fixed[index]
        return bytes(data)

    def read_rva(self, rva: int, size: int) -> bytes:
        if rva < 0 or size < 0:
            raise ValueError("RVA and size must be non-negative")
        offset = self.rva_to_offset(rva)
        if offset is None:
            raise ValueError("rva %#x is not in a section of %s" % (rva, self.path.name))
        if size > self._available(rva):
            raise ValueError("read at rva %#x size %#x crosses the file-backed section boundary" % (rva, size))
        return self.data[offset : offset + size]

    def string_at(self, rva: int, limit: int = 80) -> str | None:
        try:
            raw = self.read_rva(rva, min(limit, self._available(rva)))
        except ValueError:
            return None
        end = raw.find(b"\0")
        if end < 4:
            return None
        text = raw[:end]
        if any(byte not in _PRINTABLE for byte in text):
            return None
        return text.decode("ascii")

    def disasm(self, rva: int, count: int = 40) -> str:
        md = self._decoder()
        if count <= 0:
            raise ValueError("instruction count must be positive")
        blob = self.read_rva(rva, min(count * 16, self._available(rva)))
        lines = [self.header()]
        shown = 0
        for insn in md.disasm(blob, rva):
            note = _rip_note(self, insn)
            lines.append("rva:%#010x: %s %s%s" % (insn.address, insn.mnemonic, insn.op_str, note))
            shown += 1
            if shown >= count:
                lines.append("[count reached; continue at rva:%#x]" % (insn.address + insn.size))
                break
        if shown == 0:
            lines.append("(no instructions at %#x)" % rva)
            lines.append("next: these bytes do not decode; start on an instruction boundary: strings, xrefs, sigscan and fingerprint detail=functions print them")
        return "\n".join(lines)

    def callers(self, target: int, limit: int = 50, cursor: int = 0) -> str:
        """Byte candidates, not verified instruction boundaries or a complete call graph."""
        self._decoder()
        hits = []
        wanted = cursor + limit + 1
        for section in self._executable():
            raw = self._section_data(section)
            for match in re.finditer(b"[\xe8\xe9]", raw):
                index = match.start()
                if index + 5 > len(raw):
                    continue
                rel = int.from_bytes(raw[index + 1 : index + 5], "little", signed=True)
                site = section.VirtualAddress + index
                dest = site + 5 + rel
                if dest == target:
                    kind = "E8 call candidate" if raw[index] == 0xE8 else "E9 jump candidate"
                    hits.append("rva:%#x %s -> rva:%#x" % (site, kind, dest))
                    if len(hits) >= wanted:
                        break
            if len(hits) >= wanted:
                break
        page = hits[cursor:cursor + limit]
        lines = [self.header(), "%d byte candidate(s) -> %#x; instruction boundaries unverified; limit %d" % (len(page), target, limit)]
        lines.extend(page)
        if len(hits) >= wanted:
            lines.append(truncated_line(cursor, limit))
        elif not hits:
            lines.append(CALLERS_EMPTY)
        return "\n".join(lines)

    def xrefs(self, target: int, limit: int = 40, cursor: int = 0) -> str:
        """References to `target`.

        64-bit: rip-relative operands of the common instructions (LEA, MOV, CMP, call/jmp through a slot, SSE loads).
        32-bit: the absolute address stored little-endian in an executable section. These are byte candidates.
        """
        if self.bits == 32:
            return self._xrefs_abs(target, limit, cursor)
        hits = []
        wanted = cursor + limit + 1
        for section in self.sections:
            if not (section.Characteristics & 0x20000000):
                continue
            start = section.PointerToRawData
            raw = self.data[start : start + section.SizeOfRawData]
            base = section.VirtualAddress
            for match in re.finditer(b"[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", raw):
                modrm = match.start()
                if modrm + 5 > len(raw):
                    break
                operand = _rip_operand(raw, modrm)
                if operand is None:
                    continue
                disp = int.from_bytes(raw[modrm + 1 : modrm + 5], "little", signed=True)
                dest = base + modrm + 5 + operand[1] + disp
                if dest == target:
                    hits.append("rva:%#x -> rva:%#x" % (base + operand[0], dest))
                    if len(hits) >= wanted:
                        break
            if len(hits) >= wanted:
                break
        text = self.string_at(target) or ""
        page = hits[cursor:cursor + limit]
        lines = [self.header(), "%d RIP-relative byte candidate(s) -> %#x %s; instruction boundaries unverified; limit %d" % (len(page), target, text, limit)]
        lines.extend(page)
        if len(hits) >= wanted:
            lines.append(truncated_line(cursor, limit))
        elif not hits:
            lines.append(XREFS_EMPTY)
        return "\n".join(lines)

    def _xrefs_abs(self, target: int, limit: int, cursor: int = 0) -> str:
        needle = (self.base + target).to_bytes(4, "little")
        hits = []
        wanted = cursor + limit + 1
        for section in self.sections:
            if not (section.Characteristics & 0x20000000):
                continue
            raw = self.data[section.PointerToRawData : section.PointerToRawData + section.SizeOfRawData]
            start = 0
            while len(hits) < wanted:
                found = raw.find(needle, start)
                if found < 0:
                    break
                hits.append("rva:%#x -> rva:%#x" % (section.VirtualAddress + found, target))
                start = found + 1
        page = hits[cursor:cursor + limit]
        lines = [self.header(), "%d absolute byte candidate(s) -> %#x; instruction boundaries unverified; limit %d" % (len(page), target, limit)]
        lines.extend(page)
        if len(hits) >= wanted:
            lines.append(truncated_line(cursor, limit))
        elif not hits:
            lines.append(XREFS_EMPTY)
        return "\n".join(lines)

    def find_strings(self, pattern: str, limit: int = 30, cursor: int = 0, min_length: int = 4) -> str:
        """Data sections first, so the default page is not filled by byte runs in code that merely look printable."""
        regex = re.compile(pattern)
        lines = [self.header()]
        seen = 0
        runs = (("ascii", re.compile(rb"[\x20-\x7e]{%d,}" % min_length)),
                ("utf-16le", re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length)))
        ordered = sorted(self.sections, key=lambda section: bool(section.Characteristics & 0x20000000))
        for section in ordered:
            raw = self.data[section.PointerToRawData : section.PointerToRawData + section.SizeOfRawData]
            for encoding, printable in runs:
                for match in printable.finditer(raw):
                    text = match.group().decode(encoding)
                    if not regex.search(text):
                        continue
                    seen += 1
                    if seen <= cursor:
                        continue
                    if seen > cursor + limit:
                        lines.append(truncated_line(cursor, limit))
                        return "\n".join(lines)
                    # Return the whole string's start, not the matching substring:
                    # xrefs point to the string start even when a suffix matched.
                    rva = section.VirtualAddress + match.start()
                    clipped = text[:512] + (" [text truncated]" if len(text) > 512 else "")
                    lines.append("rva:%#x %s %s" % (rva, encoding, clipped))
        if seen <= cursor:
            lines.append("(no match)" if not cursor else "(no more matches)")
            if not cursor:
                lines.append(STRINGS_EMPTY)
        return "\n".join(lines)

    def _executable(self):
        found = [section for section in self.sections if section.Characteristics & 0x20000000]
        return found or list(self.sections[:1])

    def sections_text(self) -> str:
        lines = [self.header(), "bits %d" % self.bits]
        for section in self.sections:
            name = section.Name.rstrip(b"\0").decode("utf-8", "replace")
            marks = ""
            if section.Characteristics & 0x20000000:
                marks += "x"
            if section.Characteristics & 0x40000000:
                marks += "r"
            if section.Characteristics & 0x80000000:
                marks += "w"
            lines.append(
                "%-8s rva=%#x vsize=%#x raw=%#x %s"
                % (name, section.VirtualAddress, section.Misc_VirtualSize, section.SizeOfRawData, marks)
            )
        return "\n".join(lines)

    def imports_text(self, limit: int = 80, pattern: str = "", cursor: int = 0) -> str:
        """One line per import: its IAT slot (callers reference the slot: xrefs on it finds them), DLL and name."""
        self.pe.parse_data_directories(directories=[pefile().DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        lines = [self.header()]
        wanted = re.compile(pattern, re.I) if pattern else None
        seen = 0
        for entry in getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = entry.dll.decode("utf-8", "replace") if isinstance(entry.dll, bytes) else str(entry.dll)
            for item in entry.imports:
                if item.name:
                    label = item.name.decode("utf-8", "replace") if isinstance(item.name, bytes) else str(item.name)
                else:
                    label = "ord:%s" % item.ordinal
                if wanted and not wanted.search("%s %s" % (dll, label)):
                    continue
                seen += 1
                if seen <= cursor:
                    continue
                if seen > cursor + limit:
                    lines.append(truncated_line(cursor, limit))
                    return "\n".join(lines)
                slot = "rva:%#x" % (item.address - self.base) if item.address else "rva:?"
                lines.append("%s %s %s" % (slot, dll, label))
        if seen <= cursor:
            lines.append("(no imports)" if not pattern else "(no imports match %s)" % pattern)
        return "\n".join(lines)

    def exports_text(self, limit: int = 80, cursor: int = 0, pattern: str = "") -> str:
        self.pe.parse_data_directories(directories=[pefile().DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        lines = [self.header()]
        symbols = getattr(self.pe, "DIRECTORY_ENTRY_EXPORT", None)
        wanted = re.compile(pattern, re.I) if pattern else None
        seen = 0
        for item in symbols.symbols if symbols is not None else ():
            name = item.name.decode("utf-8", "replace") if item.name else "ord:%s" % item.ordinal
            if wanted and not wanted.search(name):
                continue
            seen += 1
            if seen <= cursor:
                continue
            if seen > cursor + limit:
                lines.append(truncated_line(cursor, limit))
                return "\n".join(lines)
            lines.append("rva:%#x %s" % (item.address, name))
        if seen <= cursor:
            lines.append("(no exports)" if not pattern else "(no exports match %s)" % pattern)
        return "\n".join(lines)

    def exported_rva(self, name: str) -> int | None:
        """The RVA of the export NAME, or None."""
        self.pe.parse_data_directories(directories=[pefile().DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        symbols = getattr(self.pe, "DIRECTORY_ENTRY_EXPORT", None)
        for item in symbols.symbols if symbols is not None else ():
            if item.name and item.name.decode("utf-8", "replace") == name:
                return item.address
        return None

    def functions_text(self, limit: int = 80, cursor: int = 0) -> str:
        """Every x64 pdata function, in address order: bounds without an engine. Leaf functions have no row."""
        directory = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3] if self.machine == 0x8664 else None
        if directory is None or directory.VirtualAddress == 0 or directory.Size < 12:
            raise ValueError("this exe has no exception directory; function bounds need pdata")
        blob = self.read_rva(directory.VirtualAddress, directory.Size)
        count = len(blob) // 12
        lines = [self.header(), "%d pdata function(s); leaf functions have no row; limit %d" % (count, limit)]
        for index in range(cursor, min(count, cursor + limit)):
            begin, end, _unwind = _runtime_function(blob, index)
            lines.append("rva:%#x-%#x size %#x" % (begin, end, end - begin))
        if count > cursor + limit:
            lines.append(truncated_line(cursor, limit))
        return "\n".join(lines)

    def sigscan(self, pattern: str, limit: int = 20, cursor: int = 0) -> str:
        from hydralysis.prologue import find_pattern, parse_expect

        expect = parse_expect(pattern)
        hits = []
        wanted = cursor + limit + 1
        for section in self._executable():
            raw = self.data[section.PointerToRawData : section.PointerToRawData + section.SizeOfRawData]
            for offset in find_pattern(raw, expect, wanted - len(hits)):
                hits.append("rva:%#x" % (section.VirtualAddress + offset))
                if len(hits) >= wanted:
                    break
            if len(hits) >= wanted:
                break
        page = hits[cursor:cursor + limit]
        lines = [self.header(), "%d hit(s) for %s" % (len(page), pattern)]
        lines.extend(page)
        if len(hits) >= wanted:
            lines.append(truncated_line(cursor, limit))
        return "\n".join(lines)

    def callees(self, rva: int, limit: int = 30, cursor: int = 0) -> str:
        cs = capstone()
        md = self._decoder()
        md.detail = True
        bounds = self._bounds(rva)
        if bounds is None:
            begin, end = rva, rva + min(0x200, self._available(rva))
            scope = "no pdata; linear decode from caller-supplied start %#x (unverified), at most 0x200 bytes, stops at int3 padding" % rva
        else:
            begin, end = bounds
            scope = "function %#x-%#x" % bounds
        blob = self.read_rva(begin, max(0, end - begin))
        hits = []
        wanted = cursor + limit + 1
        for insn in md.disasm(blob, begin):
            if bounds is None and insn.mnemonic == "int3":
                break
            if insn.id == cs.x86.X86_INS_CALL and insn.operands and insn.operands[0].type == cs.x86.X86_OP_IMM:
                hits.append("rva:%#x call rva:%#x" % (insn.address, insn.operands[0].imm))
                if len(hits) >= wanted:
                    break
        page = hits[cursor:cursor + limit]
        lines = [self.header(), scope, "%d decoded direct call(s); linear decode is not a complete control-flow graph; limit %d" % (len(page), limit)]
        lines.extend(page)
        if len(hits) >= wanted:
            lines.append(truncated_line(cursor, limit))
        return "\n".join(lines)

    def inspect(self, rva: int) -> str:
        """One picture of a function: bounds, prologue, instructions, direct callers.

        This is the local stand-in for REA's function dossier. It does not
        start Ghidra. Ask ghidra_run when you need decompiler text.
        """
        # Two different claims, kept apart: E8/E9 byte matches (call candidates, boundaries
        # unverified) and references to the address from instruction operands (data refs).
        return "\n".join((
            self.function_of(rva) if self._bounds(rva) else self.header() + "\nno pdata function contains rva:%#x; use ghidra_query action=function for analysed bounds" % rva,
            _body(self.disasm(rva, 16)),
            "--- call candidates ---",
            _body(self.callers(rva, 12)),
            "--- data references ---",
            _body(self.xrefs(rva, 12)),
        ))

    def _bounds(self, rva: int) -> tuple[int, int] | None:
        if self.machine != 0x8664:
            return None
        directory = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        if directory.VirtualAddress == 0 or directory.Size < 12:
            return None
        blob = self.read_rva(directory.VirtualAddress, directory.Size)
        count = len(blob) // 12
        lo = 0
        hi = count
        while lo < hi:
            mid = (lo + hi) // 2
            begin, end, _unwind = _runtime_function(blob, mid)
            if rva < begin:
                hi = mid
            elif rva >= end:
                lo = mid + 1
            else:
                return begin, end
        return None

    def function_of(self, rva: int) -> str:
        """The pdata function that contains `rva`, plus its first 32 bytes."""
        found = self._bounds(rva)
        lines = [self.header()]
        if found is None:
            directory = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
            if directory.VirtualAddress == 0 or directory.Size < 12:
                raise ValueError("this exe has no exception directory; function bounds need pdata")
            lines.append("no pdata function contains %#x%s" % (rva, NO_PDATA_HINT))
            return "\n".join(lines)
        begin, end = found
        first = self.read_rva(begin, min(32, end - begin))
        lines.append("function %#x-%#x size %#x" % (begin, end, end - begin))
        lines.append("prologue %s" % " ".join("%02X" % byte for byte in first))
        return "\n".join(lines)


def _runtime_function(blob: bytes, index: int) -> tuple[int, int, int]:
    offset = index * 12
    begin = int.from_bytes(blob[offset : offset + 4], "little")
    end = int.from_bytes(blob[offset + 4 : offset + 8], "little")
    unwind = int.from_bytes(blob[offset + 8 : offset + 12], "little")
    return begin, end, unwind


def _rip_note(image: Image, insn) -> str:
    if "rip" not in insn.op_str:
        return ""
    try:
        disp_text = insn.op_str.split("rip", 1)[1].split("]", 1)[0].replace(" ", "")
        disp = int(disp_text, 16)
    except (IndexError, ValueError):
        return ""
    dest = insn.address + insn.size + disp
    text = image.string_at(dest)
    note = "  ; -> rva:%#x" % dest
    if text:
        note += ' "%s"' % text
    return note


def _file_version(pe) -> str:
    try:
        pe.parse_data_directories(directories=[pefile().DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    except Exception:
        return ""
    if not hasattr(pe, "FileInfo"):
        return ""
    versions = {}
    for group in pe.FileInfo or []:
        for entry in group if isinstance(group, (list, tuple)) else (group,):
            for item in getattr(entry, "StringTable", []) or []:
                for key, value in item.entries.items():
                    name = key.decode("utf-8", "replace") if isinstance(key, bytes) else str(key)
                    if name.lower() in ("fileversion", "productversion"):
                        versions[name.lower()] = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    if versions:
        return versions.get("fileversion", versions.get("productversion", ""))
    return ""


def parse_rva(text: str, image_base: int = 0x140000000) -> int:
    text = str(text).strip().lower()
    prefix = ""
    if ":" in text:
        prefix, text = text.split(":", 1)
        if prefix not in ("rva", "va"):
            raise ValueError("address prefix must be rva: or va:")
    value = int(text, 0)
    if value < 0:
        raise ValueError("address must be non-negative")
    if prefix == "rva":
        return value
    if prefix == "va":
        if value < image_base:
            raise ValueError("VA is below this image's base")
        return value - image_base
    if value >= image_base:
        return value - image_base
    return value


def _body(text: str) -> str:
    """A section of a combined answer, without the repeated image header and the next-step line of the single tool."""
    return chr(10).join(line for line in text.splitlines() if not line.startswith(("#", "next: ")))


# --- Rust mode --------------------------------------------------------------------------------------------------
# The Rust port (rust/crates/hy-pe, hy-disasm, hy-query; bound in native/src/pe.rs) answers the same methods with the
# same text. The switch is read on every call so a test can flip it; Python stays the default and the reference.

_NATIVE_METHODS = (
    "header", "rva_to_offset", "_available", "read_rva", "string_at", "loaded_bytes", "disasm", "callers", "xrefs",
    "find_strings", "sections_text", "imports_text", "exports_text", "functions_text", "sigscan", "callees", "inspect",
    "function_of",
)


def rust_impl_enabled() -> bool:
    import os
    return _mode.rust()


def _native_image(image: "Image"):
    cached = image.__dict__.get("_native_cache")
    if cached is None or cached[0] is not image.data:
        native = _mode.load()
        cached = (image.data, native.NativeImage.from_bytes(image.path.name, image.data))
        image.__dict__["_native_cache"] = cached
    handle = cached[1]
    evidence = getattr(image, "_address_resolution", None)
    if evidence:
        import json
        handle.address_resolution = json.dumps(evidence, ensure_ascii=False)
    else:
        handle.address_resolution = None
    return handle


_RELOCATIONS = Image._relocations


def _relocations_patched(image: "Image") -> bool:
    """True while a test has replaced `Image._relocations` (a fabricated relocation table): the Rust image reads the
    table from the file's bytes, so `loaded_bytes` then runs the Python method, which asks the replacement."""
    return type(image)._relocations is not _RELOCATIONS


def _pefile_patched(image: "Image") -> bool:
    """True while a test has replaced `parse_data_directories` on this image's pefile object (it then sets the import
    directory by hand): `imports_text` runs the Python method, which reads the pefile object the test prepared."""
    parsed = getattr(image, "pe", None)
    return "parse_data_directories" in getattr(parsed, "__dict__", ())


# Methods whose Rust answer cannot see a Python-side replacement of what the Python method reads (hy-pe/TESTMAP.md).
_SEAMS = {"loaded_bytes": _relocations_patched, "imports_text": _pefile_patched}


def _reads_like_pefile(image: "Image") -> bool:
    """Whether hy-pe reads this image exactly as pefile does; an unusual layout stays with the Python methods."""
    known = image.__dict__.get("_native_exact")
    if known is None or known[0] is not image.data:
        known = (image.data, _native_image(image).pefile_exact())
        image.__dict__["_native_exact"] = known
    return known[1]


def _delegating(name: str, python_impl):
    native_name = {"_available": "available"}.get(name, name)
    seam = _SEAMS.get(name)

    def method(self, *args, **kwargs):
        if not rust_impl_enabled() or (seam is not None and seam(self)) or not _reads_like_pefile(self):
            return python_impl(self, *args, **kwargs)
        try:
            return getattr(_native_image(self), native_name)(*args, **kwargs)
        except OverflowError:
            # a cursor past what the Rust signature holds
            return python_impl(self, *args, **kwargs)
        except ValueError as error:
            # a pattern `re` takes and the regex crate does not (lookaround, backreferences, a{,2}): `api._regex` has accepted it
            if str(error).startswith("regex parse error"):
                return python_impl(self, *args, **kwargs)
            raise

    method.__name__ = name
    method.__doc__ = python_impl.__doc__
    return method


for _name in _NATIVE_METHODS:
    setattr(Image, _name, _delegating(_name, getattr(Image, _name)))
del _name


_python_fingerprint = Image.fingerprint


def _fingerprint(self) -> dict:
    if not rust_impl_enabled() or not _reads_like_pefile(self):
        return _python_fingerprint(self)
    import json
    return json.loads(_native_image(self).fingerprint_json())


Image.fingerprint = _fingerprint
