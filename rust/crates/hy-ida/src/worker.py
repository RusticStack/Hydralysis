# The Hydralysis worker inside IDA. hydralysis.exe writes this file to its data folder and starts
#     idat -A -S<this file> <database or executable>
# It connects back to the parent on a loopback port, proves itself with a token, and answers one JSON object per line.
# IDA's API belongs to the main thread, so everything runs there: between requests it continues the auto-analysis.
# When the parent goes away it saves what is worth saving and ends.
import contextlib
import io
import json
import os
import socket
import struct
import sys
import time
import warnings

import ida_auto
import ida_bytes
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idaapi
import ida_idp
import ida_kernwin
import ida_lines
import ida_loader
import ida_nalt
import ida_name
import ida_netnode
import ida_pro
import ida_range
import ida_segment
import ida_typeinf
import ida_ua
import ida_undo
import ida_xref
import idautils

# newer IDA versions mark calls as deprecated that older ones need
warnings.simplefilter("ignore", DeprecationWarning)

BADADDR = ida_idaapi.BADADDR
PROLOGUE = 16


class Refused(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class State:
    analysed = False
    dirty = False
    fresh = False
    revision = 1
    hexrays = None
    strings = None
    exports = None
    # changes that came from Hydra are applied with this set, so they are not reported back as changes made in IDA
    replaying = False
    # renames, comments and local types changed in IDA since the parent last asked (method "changes")
    journal = []
    # the IDA window serves the same methods; its user edits the database
    window = False
    # headless, set while a request that may change the database runs: a script that keeps its changes, or a type applied
    recording = False
    # the scopes of named script sessions, and the ida-domain Database (False where IDA's Python has no ida-domain)
    sessions = {}
    domain = None


def base():
    return ida_nalt.get_imagebase()


def hexa(number):
    return "0x%x" % number


def rva(ea):
    return hexa(ea - base())


def place(ea):
    return {"rva": rva(ea), "va": hexa(ea)}


def number(text):
    text = text.strip()
    return int(text, 16) if text[:2].lower() == "0x" else int(text)


def named(name):
    """The address of NAME, or of _NAME: Mach-O and some ELF builds give C names a leading underscore."""
    ea = ida_name.get_name_ea(BADADDR, name)
    return ea if ea != BADADDR or name.startswith("_") else ida_name.get_name_ea(BADADDR, "_" + name)


def address(text):
    """rva:, va:, name: or a bare number (at or above the image base: a VA) or a bare name."""
    text = str(text).strip()
    try:
        if text.startswith("rva:"):
            ea = base() + number(text[4:])
        elif text.startswith("va:"):
            ea = number(text[3:])
        elif text.startswith("name:"):
            ea = named(text[5:])
        elif text[:1].isdigit():
            ea = number(text)
            ea = ea if ea >= base() else base() + ea
        else:
            ea = named(text)
    except ValueError:
        raise Refused("bad_address", "%r is not an address" % text)
    if ea == BADADDR:
        raise Refused("bad_address", "no symbol is called %r" % text)
    if not ida_bytes.is_mapped(ea):
        raise Refused("bad_address", "%s is outside the program" % hexa(ea))
    return ea


def function_at(ea):
    func = ida_funcs.get_func(ea)
    if func is None:
        raise Refused("no_function", "no function contains %s" % hexa(ea))
    return func


def page(params, default=100):
    try:
        start = int(params.get("cursor") or 0)
    except ValueError:
        raise Refused("bad_cursor", "cursor must be the next_cursor of the previous page")
    return start, int(params.get("limit") or default)


def analysed():
    if not State.analysed:
        raise Refused("analyzing", "IDA is still analysing this program; call action=open again to wait for it")


# ---- database ------------------------------------------------------------------------------------------------------


def analyse():
    """Run the auto-analysis to its end. IDA answers nothing meanwhile; the parent knows and waits."""
    if not State.analysed:
        ida_auto.auto_wait()
        State.analysed = True


def pe_timestamp():
    node = ida_netnode.netnode("$ PE header")
    header = node.valobj() if node != ida_netnode.BADNODE else None
    return struct.unpack_from("<I", header, 8)[0] if header and len(header) >= 12 else 0


def open_database(params):
    # wait_ms 0 asks only what this database is
    if params.get("wait_ms") != 0:
        analyse()
    digest = ida_nalt.retrieve_input_file_sha256()
    if not digest:
        time.sleep(0.5)
        again = ida_nalt.retrieve_input_file_sha256()
        idb = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        seen = {
            "again": again.hex() if again else None,
            "md5": (ida_nalt.retrieve_input_file_md5() or b"").hex(),
            "input": ida_nalt.get_input_file_path(),
            "size": ida_nalt.retrieve_input_file_size(),
            "idb": idb,
            "idb_bytes": os.path.getsize(idb) if os.path.exists(idb) else None,
            "functions": ida_funcs.get_func_qty(),
            "auto_ok": ida_auto.auto_is_ok(),
        }
        raise Refused("no_digest", "this database does not record the SHA-256 of its program; open it from the executable %s" % json.dumps(seen))
    return {
        "sha256": digest.hex(),
        "image_base": hexa(base()),
        "bits": 64 if ida_ida.inf_is_64bit() else 32 if ida_ida.inf_is_32bit_exactly() else 16,
        "functions": ida_funcs.get_func_qty(),
        "pe_timestamp": pe_timestamp(),
        "format": ida_loader.get_file_type_name(),
        "processor": ida_ida.inf_get_procname(),
        "pe_size": ida_nalt.retrieve_input_file_size(),
        "engine_version": ida_kernwin.get_kernel_version(),
        "revision": State.revision,
        "analyzing": not State.analysed,
        "window": State.window,
    }


def save():
    path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    if not ida_loader.save_database(path, 0):
        raise Refused("save_failed", "IDA could not save %s" % path)
    State.dirty = False


def save_database(params):
    if State.dirty:
        save()
    return {"saved": True}


# ---- reading -------------------------------------------------------------------------------------------------------


def name_source(ea):
    if State.exports is None:
        State.exports = {entry[2] for entry in idautils.Entries()}
    if ea in State.exports:
        return "export"
    return "user_label" if ida_bytes.has_user_name(ida_bytes.get_flags(ea)) else "auto"


def function_row(func):
    ea = func.start_ea
    spans = list(idautils.Chunks(ea))
    chunks = [{"start_rva": rva(start), "end_rva": rva(end)} for start, end in spans]
    return {
        **place(ea),
        "end_rva": rva(func.end_ea),
        "size": sum(end - start for start, end in spans),
        "name": ida_funcs.get_func_name(ea),
        "name_source": name_source(ea),
        "library": bool(func.flags & ida_funcs.FUNC_LIB),
        "thunk": bool(func.flags & ida_funcs.FUNC_THUNK),
        "chunks": chunks,
        "prologue_hex": (ida_bytes.get_bytes(ea, min(PROLOGUE, func.end_ea - ea)) or b"").hex(),
    }


def functions(params):
    analysed()
    start, limit = page(params)
    wanted = str(params.get("contains") or "").lower()
    # getn_func numbers the functions in the order idautils.Functions() lists them, so a page costs its own rows only
    total, rows, index = ida_funcs.get_func_qty(), [], start
    while index < total and len(rows) < limit:
        func = ida_funcs.getn_func(index)
        index += 1
        if func is None or (wanted and wanted not in ida_funcs.get_func_name(func.start_ea).lower()):
            continue
        rows.append(function_row(func))
    return {"total": total, "functions": rows, "next_cursor": str(index) if index < total else None}


def decompile(params):
    analysed()
    func = function_at(address(params.get("address", "")))
    if State.hexrays is None:
        State.hexrays = bool(ida_hexrays.init_hexrays_plugin())
    if not State.hexrays:
        raise Refused("no_decompiler", "this IDA has no Hex-Rays decompiler for this program")
    failure = ida_hexrays.hexrays_failure_t()
    code = ida_hexrays.decompile_func(func, failure, ida_hexrays.DECOMP_NO_WAIT)
    if code is None:
        raise Refused("decompile_failed", "%s at %s" % (failure.desc(), hexa(failure.errea)))
    prototype = code.type.dstr() if code.type else ""
    name = ida_funcs.get_func_name(func.start_ea)
    lines = [ida_lines.tag_remove(line.line) for line in code.get_pseudocode()]
    signature = ida_typeinf.print_type(func.start_ea, ida_typeinf.PRTYPE_1LINE) or prototype
    return {**place(func.start_ea), "name": name, "signature": signature, "pseudocode": "\n".join(lines) + "\n"}


def disasm(params):
    ea = address(params.get("address", ""))
    start, rows = ea, []
    while len(rows) < int(params.get("count") or 40) and ida_bytes.is_mapped(ea):
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            break
        insn = ida_ua.insn_t()
        size = ida_ua.decode_insn(insn, ea)
        if size <= 0:
            break
        text = ida_lines.tag_remove(ida_lines.generate_disasm_line(ea, 0) or "")
        operands = [ida_lines.tag_remove(ida_ua.print_operand(ea, n) or "") for n in range(8)]
        rows.append(
            {
                **place(ea),
                "bytes": (ida_bytes.get_bytes(ea, size) or b"").hex(" ").upper(),
                "mnemonic": ida_ua.ua_mnem(ea) or "",
                "operands": ", ".join(one for one in operands if one),
                "text": text,
            }
        )
        ea += size
    return {**place(start), "instructions": rows}


def code_kind(kind):
    if kind in (ida_xref.fl_CF, ida_xref.fl_CN):
        return "call"
    return "jump" if kind in (ida_xref.fl_JF, ida_xref.fl_JN) else None


def data_kind(kind):
    return {ida_xref.dr_W: "data_write", ida_xref.dr_R: "data_read"}.get(kind, "data_offset")


def indirect(ea):
    """Whether the call or jump at EA goes through memory or a register."""
    insn = ida_ua.insn_t()
    return ida_ua.decode_insn(insn, ea) > 0 and insn.ops[0].type not in (ida_ua.o_near, ida_ua.o_far)


def edge(site, other, kind):
    row = {**place(other), "kind": kind, "site_rva": rva(site), "is_indirect": indirect(site)}
    owner = ida_funcs.get_func(other)
    row["name"] = ida_funcs.get_func_name(owner.start_ea) if owner else ida_name.get_name(other)
    return row


def is_branch(ea):
    insn = ida_ua.insn_t()
    if ida_ua.decode_insn(insn, ea) <= 0:
        return None
    return "call" if ida_idp.is_call_insn(insn) else "jump" if ida_idp.is_indirect_jump_insn(insn) else None


def xrefs(params):
    analysed()
    ea, limit, direction = address(params.get("address", "")), int(params.get("limit") or 100), params.get("direction", "both")
    out = {**place(ea), "callers": [], "callees": [], "data_refs": [], "indirect_resolved": [], "truncated": False}

    def add(name, row):
        if len(out[name]) < limit:
            out[name].append(row)
        else:
            out["truncated"] = True

    if direction in ("to", "both"):
        for ref in idautils.XrefsTo(ea):
            kind = code_kind(ref.type)
            if ref.iscode and kind:
                add("callers", edge(ref.frm, ref.frm, kind))
            elif not ref.iscode and (through := is_branch(ref.frm)):
                # call [slot]: the target of the reference is the slot
                add("callers", edge(ref.frm, ref.frm, through))
            elif not ref.iscode:
                add("data_refs", {"from_rva": rva(ref.frm), "to_rva": rva(ea), "kind": data_kind(ref.type)})
    if direction in ("from", "both"):
        func = ida_funcs.get_func(ea)
        sites = idautils.FuncItems(ea) if func and func.start_ea == ea else [ea]
        for site in sites:
            for ref in idautils.XrefsFrom(site, ida_xref.XREF_FAR):
                kind = code_kind(ref.type)
                if ref.iscode and kind:
                    if kind == "jump" and func and ida_funcs.func_contains(func, ref.to):
                        continue
                    add("callees", edge(site, ref.to, kind))
                elif not ref.iscode and (through := is_branch(site)):
                    add("callees", edge(site, ref.to, through))
                elif not ref.iscode:
                    add("data_refs", {"from_rva": rva(site), "to_rva": rva(ref.to), "kind": data_kind(ref.type)})
    return out


def strings(params):
    analysed()
    start, limit = page(params)
    wanted, least = str(params.get("contains") or "").lower(), int(params.get("min_len") or 4)
    if State.strings is None or State.strings[0] != least:
        found = idautils.Strings()
        found.setup(strtypes=[ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16], minlen=least)
        # the text of each string is read when a page first needs it, and kept as long as the list
        State.strings = (least, [[one.ea, one.strtype, one.length, None, None] for one in found if one is not None])
    table, rows, index = State.strings[1], [], start
    while index < len(table) and len(rows) < limit:
        entry = table[index]
        index += 1
        ea, kind, length, text, lower = entry
        if text is None:
            raw = ida_bytes.get_strlit_contents(ea, length, kind) or b""
            text = entry[3] = raw.decode("utf-8", "replace")
            lower = entry[4] = text.lower()
        if wanted and wanted not in lower:
            continue
        row = {**place(ea), "encoding": "utf-16" if kind == ida_nalt.STRTYPE_C_16 else "ascii", "text": text}
        if params.get("with_xrefs", True):
            sources = [ref.frm for ref in idautils.XrefsTo(ea)]
            row["xref_count"], row["sample_xref_rvas"] = len(sources), [rva(one) for one in sources[:5]]
        rows.append(row)
    return {"total": len(table), "strings": rows, "next_cursor": str(index) if index < len(table) else None}


# ---- types ---------------------------------------------------------------------------------------------------------


def type_row(name, tif, full):
    kind = (
        "struct" if tif.is_struct()
        else "union" if tif.is_union()
        else "enum" if tif.is_enum()
        else "prototype" if tif.is_func()
        else "typedef"
    )  # fmt: skip
    size = tif.get_size()
    row = {"name": name, "kind": kind, "size": 0 if size == ida_typeinf.BADSIZE else size}
    if not full:
        return row
    details = ida_typeinf.udt_type_data_t()
    if kind in ("struct", "union") and tif.get_udt_details(details):
        row["alignment"], row["fields"] = details.effalign, []
        for member in details:
            field = {"offset": member.offset // 8, "name": member.name, "type": member.type.dstr()}
            if member.is_bitfield():
                width = ida_typeinf.bitfield_type_data_t()
                member.type.get_bitfield_details(width)
                field["offset"] = member.offset // 8 // width.nbytes * width.nbytes
                field.update(size=width.nbytes, bit_offset=member.offset - field["offset"] * 8, bit_width=width.width)
            else:
                field["size"] = (member.size + 7) // 8
            row["fields"].append(field)
    enum = ida_typeinf.enum_type_data_t()
    if kind == "enum" and tif.get_enum_details(enum):
        row["members"] = [{"name": one.name, "value": one.value} for one in enum]
    row["declaration"] = tif._print(name, ida_typeinf.PRTYPE_TYPE | ida_typeinf.PRTYPE_DEF | ida_typeinf.PRTYPE_SEMI | ida_typeinf.PRTYPE_1LINE)
    return row


def vtable_rows(name):
    """The MSVC vtables of class NAME: ??_7Name@@6B...@ with the functions their slots point to."""
    parts = "@".join(reversed(name.split("::")))
    prefix, width, rows = "??_7%s@@6B" % parts, 8 if ida_ida.inf_is_64bit() else 4, []
    for ea, symbol in idautils.Names():
        if not symbol.startswith(prefix):
            continue
        slots, at = [], ea
        while not slots or not ida_name.get_name(at):
            target = ida_bytes.get_qword(at) if width == 8 else ida_bytes.get_dword(at)
            func = ida_funcs.get_func(target) if ida_bytes.is_mapped(target) else None
            if func is None or func.start_ea != target:
                break
            slots.append({"slot_index": len(slots), "fn_rva": rva(target), "fn_name": ida_funcs.get_func_name(target)})
            at += width
        if slots:
            rows.append({"name": name, "kind": "vtable", "size": len(slots) * width, "symbol": symbol, "vtable_rva": rva(ea), "slot_count": len(slots), "slots": slots})
    return rows


def named_type(name):
    tif = ida_typeinf.tinfo_t()
    return tif if tif.get_named_type(ida_typeinf.get_idati(), name) else None


def apply_type(params):
    name, declaration = params.get("name"), params.get("declaration")
    ea = address(params["address"]) if params.get("address") else None
    State.dirty = True
    if declaration and not (ea is not None and "(" in declaration and "{" not in declaration):
        text = declaration if declaration.rstrip().endswith(";") else declaration + ";"
        errors = ida_typeinf.parse_decls(ida_typeinf.get_idati(), text, None, ida_typeinf.HTI_DCL | ida_typeinf.HTI_PAKDEF)
        if errors:
            raise Refused("bad_declaration", "IDA cannot parse the declaration (%d error(s))" % errors)
        if name and named_type(name) is None:
            raise Refused("bad_declaration", "the declaration does not define %r" % name)
    elif declaration:
        text = declaration if declaration.rstrip().endswith(";") else declaration + ";"
        if not ida_typeinf.apply_cdecl(None, ea, text, ida_typeinf.TINFO_DEFINITE):
            raise Refused("bad_declaration", "IDA cannot apply the declaration at %s" % hexa(ea))
        ida_hexrays.mark_cfunc_dirty(ea)
        return {"applied": True, "types": [], "address": place(ea), "type": ida_typeinf.print_type(ea, ida_typeinf.PRTYPE_1LINE)}
    if not name:
        return {"applied": True, "types": []}
    tif = named_type(name)
    if tif is None:
        raise Refused("no_type", "no local type is called %r" % name)
    if ea is not None and not ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE):
        raise Refused("apply_failed", "IDA cannot apply %r at %s" % (name, hexa(ea)))
    ida_hexrays.clear_cached_cfuncs()
    return {"applied": True, "types": [type_row(name, tif, True)]}


def types(params):
    analysed()
    action, name = params.get("action", "list"), params.get("name")
    if action == "apply":
        with replay(params), recording():
            return apply_type(params)
    if name:
        tif, rows = named_type(name), vtable_rows(name)
        if tif is not None:
            rows.insert(0, type_row(name, tif, True))
        if not rows:
            raise Refused("no_type", "no local type or vtable is called %r" % name)
        return {"types": rows}
    if action == "get":
        raise Refused("no_name", "types get needs a name")
    start, limit = page(params)
    wanted, til = str(params.get("contains") or "").lower(), ida_typeinf.get_idati()
    total, rows, index = ida_typeinf.get_ordinal_count(til), [], start
    while index < total and len(rows) < limit:
        index += 1
        tif = ida_typeinf.tinfo_t()
        if not tif.get_numbered_type(til, index):
            continue
        one = tif.get_type_name()
        if one and wanted in one.lower():
            rows.append(type_row(one, tif, action == "export"))
    return {"total": total, "types": rows, "next_cursor": str(index) if index < total else None}


def rename(params):
    """NAME at an address; with `local`, the local variable of that name in the function there. An agent's rename is a change
    made in IDA (it reaches Hydra); Hydra's own, replayed, is not."""
    where = params.get("address") or params["rva"]
    ea, name = address(where if str(where).startswith(("rva:", "va:", "name:")) else "rva:" + str(where)), params["name"]
    local = params.get("local")
    if local:
        func = ida_funcs.get_func(ea)
        if func is None:
            raise Refused("no_function", "no function contains %s, so it has no local variable %r" % (hexa(ea), local))
        if not ida_hexrays.rename_lvar(func.start_ea, local, name):
            raise Refused("rename_failed", "the function at %s has no local variable %r, or IDA refuses %r" % (hexa(func.start_ea), local, name))
        State.dirty = True
        ida_hexrays.mark_cfunc_dirty(func.start_ea)
        return {"renamed": True, "function": place(func.start_ea), "local": local, "name": name}
    with replay(params), recording():
        named = ida_name.set_name(ea, name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE)
    if not named:
        raise Refused("rename_failed", "IDA refuses the name %r at %s" % (name, hexa(ea)))
    State.dirty = True
    ida_hexrays.clear_cached_cfuncs()
    return {"renamed": True, "rva": rva(ea), "name": ida_name.get_name(ea)}


# ---- changes made in IDA -------------------------------------------------------------------------------------------


def journal_path():
    """Beside the database, so a change made while nobody asked (in the IDA window, or before a crash) waits for the next ask."""
    return ida_loader.get_path(ida_loader.PATH_TYPE_IDB) + ".hy-changes.jsonl"


def load_journal():
    with contextlib.suppress(OSError, ValueError):
        with open(journal_path(), encoding="utf-8") as kept:
            State.journal = [json.loads(line) for line in kept if line.strip()]


def note(change):
    """Keep one change made in IDA; the analysis and Hydra's own changes are not changes made in IDA. Headless, only a script
    or a type an agent applies changes the database; in a window, so does whoever uses it."""
    if State.replaying or not (State.window or State.recording) or not ida_auto.auto_is_ok():
        return
    change["ts"] = time.time_ns()
    State.journal.append(change)
    State.revision += 1
    with contextlib.suppress(OSError):
        with open(journal_path(), "a", encoding="utf-8") as kept:
            kept.write(json.dumps(change) + "\n")


class Journal(ida_idp.IDB_Hooks):
    def renamed(self, ea, new_name, local_name, old_name):
        if not local_name and new_name and ida_bytes.has_user_name(ida_bytes.get_flags(ea)):
            note({"kind": "rename", "rva": rva(ea), "before": old_name or None, "after": new_name})
        return 0

    def cmt_changed(self, ea, repeatable):
        note({"kind": "comment", "rva": rva(ea), "after": ida_bytes.get_cmt(ea, repeatable) or "", "repeatable": bool(repeatable)})
        return 0

    def range_cmt_changed(self, kind, a, cmt, repeatable):
        if kind == ida_range.RANGE_KIND_FUNC:
            note({"kind": "comment", "rva": rva(a.start_ea), "after": cmt or "", "repeatable": bool(repeatable), "function": True})
        return 0

    def local_types_changed(self, ltc, ordinal, name):
        if name and ltc != ida_idp.LTC_DELETED:
            note({"kind": "type_def", "name": name})
        return 0


def changes(params):
    """The changes made in IDA since the last ask, oldest first; a type is described as it is now."""
    out, typed = [], set()
    for change in reversed(State.journal):
        if change["kind"] == "type_def":
            if change["name"] in typed:
                continue
            typed.add(change["name"])
            tif = named_type(change["name"])
            if tif is None:
                continue
            change = {**change, "type": type_row(change["name"], tif, True)}
        out.append(change)
    out.reverse()
    State.journal = []
    with contextlib.suppress(OSError):
        open(journal_path(), "w").close()
    return {"changes": out}


@contextlib.contextmanager
def recording():
    State.recording = True
    try:
        yield
    finally:
        State.recording = False


@contextlib.contextmanager
def replay(params):
    State.replaying = bool(params.get("replay"))
    try:
        yield
    finally:
        State.replaying = False


def comment(params):
    ea, text = address(params["address"]), str(params.get("comment") or "")
    with replay(params), recording():
        func = ida_funcs.get_func(ea)
        # a plate (Hydra's comment at an address) is the function's comment where a function starts
        if not (params.get("function") or (params.get("plate") and func is not None and func.start_ea == ea)):
            func = None
        done = ida_funcs.set_func_cmt(func, text, bool(params.get("repeatable"))) if func else ida_bytes.set_cmt(ea, text, bool(params.get("repeatable")))
    if not done:
        raise Refused("comment_failed", "IDA refuses the comment at %s" % hexa(ea))
    State.dirty = True
    ida_hexrays.clear_cached_cfuncs()
    return {"commented": True, "rva": rva(ea)}


def patch(params):
    """BYTES (hex) written into the database at an address, after checking that what is there is `expect` when it is given;
    `revert` puts back the program's original bytes. The input file is never written."""
    ea = address(params["address"])
    if params.get("revert"):
        count = int(params.get("size") or 0)
        if count <= 0:
            raise Refused("bad_size", "revert needs the number of bytes (size)")
        before = ida_bytes.get_bytes(ea, count) or b""
        for offset in range(count):
            ida_bytes.revert_byte(ea + offset)
        after = ida_bytes.get_bytes(ea, count) or b""
    else:
        try:
            data = bytes.fromhex(str(params.get("bytes") or "").replace(" ", ""))
        except ValueError:
            raise Refused("bad_bytes", "bytes must be hexadecimal, such as 90 90 or 9090")
        if not data:
            raise Refused("bad_bytes", "patch needs bytes")
        before = ida_bytes.get_bytes(ea, len(data)) or b""
        if len(before) != len(data):
            raise Refused("unmapped", "%d bytes at %s are not all in the program" % (len(data), hexa(ea)))
        expect = params.get("expect")
        if expect is not None:
            try:
                wanted = bytes.fromhex(str(expect).replace(" ", ""))
            except ValueError:
                raise Refused("bad_bytes", "expect must be hexadecimal")
            if wanted != before[: len(wanted)]:
                raise Refused("bytes_differ", "%s holds %s, not %s: nothing was written" % (hexa(ea), before[: len(wanted)].hex(" "), wanted.hex(" ")))
        ida_bytes.patch_bytes(ea, data)
        after = ida_bytes.get_bytes(ea, len(data)) or b""
    original = bytes(ida_bytes.get_original_byte(ea + offset) & 0xFF for offset in range(len(after)))
    State.dirty = True
    State.strings = None
    ida_hexrays.clear_cached_cfuncs()
    return {"patched": True, "address": place(ea), "before": before.hex(" "), "after": after.hex(" "), "original": original.hex(" ")}


DATA_SIZES = {1: ida_bytes.byte_flag, 2: ida_bytes.word_flag, 4: ida_bytes.dword_flag, 8: ida_bytes.qword_flag}


def define(params):
    """What the bytes at an address are: a function (to `end` or as far as IDA finds), code, data of `size` bytes, a C
    string, or nothing (`undefine`, `size` bytes)."""
    ea, kind, size = address(params["address"]), params.get("kind"), int(params.get("size") or 0)
    with recording():
        if kind == "function":
            end = address(params["end"]) if params.get("end") else BADADDR
            done = ida_funcs.add_func(ea, end)
        elif kind == "code":
            done = ida_ua.create_insn(ea) > 0
        elif kind == "data":
            flag = DATA_SIZES.get(size or 1)
            if flag is None:
                raise Refused("bad_size", "data size must be 1, 2, 4 or 8")
            done = ida_bytes.create_data(ea, flag(), size or 1, BADADDR)
        elif kind == "string":
            done = ida_bytes.create_strlit(ea, size, ida_nalt.STRTYPE_C)
        elif kind == "undefine":
            done = ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, size or 1)
        else:
            raise Refused("bad_kind", "define kind must be function, code, data, string or undefine")
        ida_auto.auto_wait()
    if not done:
        raise Refused("define_failed", "IDA refuses to make %s at %s" % (kind, hexa(ea)))
    State.dirty = True
    State.strings = None
    ida_hexrays.clear_cached_cfuncs()
    func = ida_funcs.get_func(ea)
    return {
        "defined": kind,
        "address": place(ea),
        "item_size": ida_bytes.get_item_size(ea),
        "function": {"start": place(func.start_ea), "end": place(func.end_ea), "name": ida_funcs.get_func_name(func.start_ea)} if func else None,
    }


# ---- scripts -------------------------------------------------------------------------------------------------------


def domain():
    """The ida-domain Database of the open database, when IDA's Python has the ida-domain package; None otherwise."""
    if State.domain is None:
        try:
            import ida_domain

            State.domain = ida_domain.Database.open()
        except Exception:
            State.domain = False
    return State.domain or None


class Late(BaseException):
    pass


@contextlib.contextmanager
def deadline(seconds):
    """Raise Late in the running script once SECONDS passed. An exception set from another thread never arrives inside IDA, so
    the script's own loops and calls look at the clock."""
    end = time.monotonic() + seconds

    def look(*_):
        if time.monotonic() > end:
            raise Late()

    monitoring = getattr(sys, "monitoring", None)
    if monitoring is None:

        def tracer(*_):
            look()
            return tracer

        sys.settrace(tracer)
        try:
            yield
        finally:
            sys.settrace(None)
        return
    tool = next(one for one in (4, 3, 5, 2, 1, 0) if monitoring.get_tool(one) is None)
    monitoring.use_tool_id(tool, "hydralysis")
    events = monitoring.events.JUMP | monitoring.events.PY_START
    for event in (monitoring.events.JUMP, monitoring.events.PY_START):
        monitoring.register_callback(tool, event, look)
    monitoring.set_events(tool, events)
    try:
        yield
    finally:
        monitoring.set_events(tool, 0)
        monitoring.free_tool_id(tool)


def execute_python(params, timeout_ms):
    """Run CODE, which reads its arguments from `args`. A readonly script runs inside an undo point that is taken back."""
    analysed()
    readonly, out, session = bool(params.get("readonly")), io.StringIO(), params.get("session")
    # a named session keeps what its scripts define, for the life of this IDA
    scope = State.sessions.setdefault(session, {"__name__": "__main__"}) if session else {"__name__": "__main__"}
    scope["args"] = params.get("args") or []
    scope.setdefault("db", domain())
    kept = len(State.journal)
    if readonly and not ida_undo.create_undo_point("hydralysis", "readonly script"):
        raise Refused("no_undo", "IDA cannot take changes back in this database, so a readonly script is refused")
    failure = None
    try:
        with deadline(timeout_ms / 1000), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            with recording() if not readonly else contextlib.nullcontext():
                exec(compile(params["code"], "<script>", "exec"), scope)
    except Late:
        failure = "the script was stopped after %d s" % (timeout_ms // 1000)
    except SystemExit:
        pass
    except BaseException as error:
        import traceback

        failure = "".join(traceback.format_exception(error)[2:]).strip() or repr(error)
    finally:
        if readonly:
            ida_undo.perform_undo()
            # what the undo took back was never a change
            del State.journal[kept:]
            with contextlib.suppress(OSError):
                with open(journal_path(), "w", encoding="utf-8") as rewritten:
                    rewritten.writelines(json.dumps(change) + "\n" for change in State.journal)
        else:
            State.dirty = True
        State.strings = None
        ida_hexrays.clear_cached_cfuncs()
    result = scope.pop("result", None) if session else scope.get("result")
    try:
        json.dumps(result)
    except (TypeError, ValueError):
        result = repr(result)
    if failure:
        raise Refused("script_failed", failure + ("\n--- output ---\n" + out.getvalue()[-4000:] if out.getvalue() else ""))
    return {"output": out.getvalue(), "result": result}


# ---- the conversation ----------------------------------------------------------------------------------------------

METHODS = {
    "open_database": open_database,
    "save_database": save_database,
    "functions": functions,
    "decompile": decompile,
    "disasm": disasm,
    "xrefs": xrefs,
    "strings": strings,
    "types": types,
    "rename": rename,
    "comment": comment,
    "patch": patch,
    "define": define,
    "changes": changes,
    "ping": lambda params: {"pong": True},
}


def answer(request):
    method = request.get("method")
    try:
        if method == "execute_python":
            result = execute_python(request.get("params") or {}, request.get("timeout_ms") or 60000)
        elif method in METHODS:
            result = METHODS[method](request.get("params") or {})
        else:
            raise Refused("unknown_method", "unknown method %r" % method)
        return {"id": request["id"], "ok": True, "result": result}
    except Refused as error:
        return {"id": request["id"], "ok": False, "error": {"code": error.code, "message": str(error)}}
    except Exception as error:
        return {"id": request["id"], "ok": False, "error": {"code": "ida_error", "message": "%s: %s" % (type(error).__name__, error)}}


def serve(link):
    """Answer until the parent closes the connection or asks to end."""
    waiting = b""
    while True:
        data = link.recv(1 << 16)
        if not data:
            return
        waiting += data
        while b"\n" in waiting:
            line, waiting = waiting.split(b"\n", 1)
            request = json.loads(line)
            if request.get("method") == "close_database":
                finish()
                link.sendall(json.dumps({"id": request["id"], "ok": True, "result": {"closed": True}}).encode() + b"\n")
                return
            link.sendall(json.dumps(answer(request)).encode() + b"\n")
            if State.fresh and State.analysed:
                # keep hours of analysis even if this process is ended by force later
                State.fresh = False
                save()


def finish():
    if State.dirty:
        save()


def main():
    fresh = os.environ.pop("HYDRALYSIS_IDA_FRESH", "") == "1"
    port, token = int(os.environ.pop("HYDRALYSIS_IDA_PORT")), os.environ.pop("HYDRALYSIS_IDA_TOKEN")
    State.dirty = State.fresh = fresh
    load_journal()
    hooks = Journal()
    hooks.hook()
    path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    # what a cached answer may rely on: a new number whenever the saved database is another one
    State.revision = time.time_ns() if fresh or not os.path.exists(path) else os.stat(path).st_mtime_ns ^ os.path.getsize(path)
    link = socket.create_connection(("127.0.0.1", port))
    link.sendall(token.encode() + b"\n")
    if not ida_auto.auto_is_ok():
        State.dirty = True
    with contextlib.suppress(OSError):
        serve(link)
    finish()
    # the saved file is complete: drop the unpacked working copy instead of packing it again
    ida_loader.set_database_flag(ida_loader.DBFL_KILL)
    ida_pro.qexit(0)


# idat runs this file with the parent's port. IDA imports every plugin when it starts, before any database is open, and a
# worker's IDA has the port too: the copy in the plugin (ida_window.py) must not serve from that import.
if os.environ.get("HYDRALYSIS_IDA_PORT") and not __name__.startswith("__plugins__"):
    main()
