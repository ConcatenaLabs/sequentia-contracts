"""Contract descriptors read with no compiler: address derivation, and the
checks of version 3.

A version 2 descriptor describes a taproot tree of Simplicity leaves (version
0xbe), tapscript leaves (0xc4) and hidden data leaves; an instance's output is
its parameters and slots put in place in that tree, then one curve tweak. A
version 1 descriptor is the tree

    P2TR(internal_key, TapBranch(TapLeaf_0xbe(CMR), H_TapData(param_bytes)))

and is read as that version 2 tree. A version 3 descriptor is a version 2 tree
that carries its Simplicity programs compiled; this module checks them with
sequentia_simplicity, beside it. This module needs only the Python standard
library. docs/descriptor.md is the specification.
"""
import hashlib
import json

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

LEAF_VERSION_SIMPLICITY = 0xBE
LEAF_VERSION_TAPSCRIPT = 0xC4
WIDTHS = {"u8": 1, "u16": 2, "u32": 4, "u64": 8, "u128": 16, "u256": 32, "Pubkey": 32}
ROLES = ("pubkey", "asset", "amount", "script_hash", "height", "time", "hash", "feed", "number",
         "sequence")
NUMS_KEY = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
INTEGER_LIMIT = 2**53
MAX_JSON_DEPTH = 300
MAX_TREE_DEPTH = 128
SEQUENCE_BITS = (1 << 22) | 0xFFFF
V1_PROGRAM_LEAF, V1_DATA_LEAF = "program", "params"
SEQUENTIA_BUDGET = {"per_witness_byte": 4, "offset": 50, "max": 4000050}

# The shape of each version: every field, its type, and which are optional
# (a "?" suffix). An object with any other field is refused. A version 2
# tree is checked by _node, not by shape.
_STR, _INT = "str", "int"
_PARAM = {"name": _STR, "type": _STR, "role": _STR, "label": _STR}
_WITNESS = {"name": _STR, "type": _STR, "source": _STR}
_COMPILER = {"name": _STR, "version": _STR}
_TEMPLATE_V1 = {
    "name": _STR, "version": _INT, "summary": _STR, "layout": _STR,
    "internal_key": _STR, "key_path?": _STR,
    "program": {"source": _STR, "source_sha256": _STR, "cmr": _STR,
                "compiler": _COMPILER, "witness": [_WITNESS]},
    "params": [_PARAM],
    "paths": [{"name": _STR, "who": _STR, "effect": _STR}],
}
_TEMPLATE_V2 = {
    "name": _STR, "version": _INT, "summary": _STR, "internal_key": _STR, "key_path?": _STR,
    "params": [_PARAM], "slots": [_PARAM],
    "budget": {"per_witness_byte": _INT, "offset": _INT, "max": _INT},
    "tree": "tree",
    "paths": [{"name": _STR, "who": _STR, "effect": _STR, "leaf?": _STR}],
}
_SIMPLICITY_LEAF = {"source": _STR, "source_sha256": _STR, "cmr": _STR, "compiler": _COMPILER,
                    "witness": [_WITNESS], "max_cost_wu": _INT}
_CHAINS = [{"name": _STR, "genesis": "str|null", "bech32_hrp": _STR}]


class _At:
    """Where in a file a value is: made in constant time, written out only
    when a refusal names it (charged then by its parts)."""
    __slots__ = ("up", "seg")

    def __init__(self, up, seg):
        self.up, self.seg = up, seg

    def __str__(self):
        parts, cur = [], self
        while isinstance(cur, _At):
            parts.append(cur.seg)
            cur = cur.up
        parts.append(str(cur))
        _charge(len(parts))
        return "".join(reversed(parts))


def _charge(n=1):
    _simplicity().step(n)


def _descriptor_shape(template):
    return {"descriptor": _INT, "template": template, "template_hash": _STR,
            "chains": _CHAINS, "measured?": "any"}


def _check(value, shape, at):
    _charge()
    if shape in ("any", "tree"):
        return
    if isinstance(shape, dict):
        if not isinstance(value, dict):
            raise ValueError("%s is not an object" % at)
        fields = {k.rstrip("?"): k.endswith("?") for k in shape}
        _charge(len(value))
        for k in value:
            if k not in fields:
                raise ValueError("%s: unknown field %s" % (at, k))
        for k, optional in fields.items():
            if k in value:
                _check(value[k], shape[k + "?" if optional else k], _At(at, "." + k))
            elif not optional:
                raise ValueError("%s: missing field %s" % (at, k))
    elif isinstance(shape, list):
        if not isinstance(value, list):
            raise ValueError("%s is not an array" % at)
        for i, item in enumerate(value):
            _check(item, shape[0], _At(at, "[%d]" % i))
    elif shape == _INT:
        if type(value) is not int or not 0 <= value < INTEGER_LIMIT:
            raise ValueError("%s: %r is not an integer in [0, 2^53)" % (at, value))
    elif shape == _STR:
        if not isinstance(value, str):
            raise ValueError("%s is not a string" % at)
    elif shape == "str|null":
        if value is not None and not isinstance(value, str):
            raise ValueError("%s is not a string or null" % at)


def _integers(value, at):
    """Every number anywhere is an integer in [0, 2^53). A walk without
    recursion, charged per value; the path is written only for a refusal."""
    stack = [(value, at)]
    while stack:
        _charge()
        v, where = stack.pop()
        if isinstance(v, bool) or v is None or isinstance(v, str):
            continue
        if isinstance(v, dict):
            for k, x in reversed(list(v.items())):
                stack.append((x, _At(where, "." + k)))
        elif isinstance(v, list):
            for i in range(len(v) - 1, -1, -1):
                stack.append((v[i], _At(where, "[%d]" % i)))
        elif type(v) is not int or not 0 <= v < INTEGER_LIMIT:
            raise ValueError("%s: %r is not an integer in [0, 2^53)" % (where, v))


def _printable(s):
    return all(0x20 <= ord(c) < 0x7F for c in s)


def _ascii(value, at):
    """Every string and field name of a template is printable ASCII. A walk
    without recursion, charged per value and per character; the path is
    written only for a refusal."""
    stack = [(value, at)]
    while stack:
        _charge()
        v, where = stack.pop()
        if isinstance(v, str):
            _charge(len(v))
            if not _printable(v):
                raise ValueError("%s: a template is printable ASCII" % where)
        elif isinstance(v, dict):
            for k in v:
                _charge(len(k))
                if not _printable(k):
                    raise ValueError("%s: a template is printable ASCII" % where)
            for k, x in reversed(list(v.items())):
                stack.append((x, _At(where, "." + k)))
        elif isinstance(v, list):
            for i in range(len(v) - 1, -1, -1):
                stack.append((v[i], _At(where, "[%d]" % i)))


def _node(v, depth, at):
    """A version 2 tree node, as ("branch", a, b) or (kind, name, body)."""
    if depth > MAX_TREE_DEPTH:
        raise ValueError("%s: the tree is deeper than %d" % (at, MAX_TREE_DEPTH))
    if not isinstance(v, dict):
        raise ValueError("%s is not an object" % at)
    if "branch" in v:
        for k in v:
            if k != "branch":
                raise ValueError("%s: unknown field %s" % (at, k))
        kids = v["branch"]
        if not isinstance(kids, list) or len(kids) != 2:
            raise ValueError("%s.branch is not an array of two nodes" % at)
        return ("branch", _node(kids[0], depth + 1, at + ".branch[0]"),
                _node(kids[1], depth + 1, at + ".branch[1]"))
    kinds = ("simplicity", "tapscript", "data")
    for k in v:
        if k != "leaf" and k not in kinds:
            raise ValueError("%s: unknown field %s" % (at, k))
    if "leaf" not in v:
        raise ValueError("%s: missing field leaf" % at)
    if not isinstance(v["leaf"], str):
        raise ValueError("%s.leaf is not a string" % at)
    present = [k for k in kinds if k in v]
    if len(present) != 1:
        raise ValueError("%s: a leaf has exactly one of simplicity, tapscript and data" % at)
    kind, name, body = present[0], v["leaf"], v[present[0]]
    if kind == "simplicity":
        _check(body, _SIMPLICITY_LEAF, at + ".simplicity")
        return ("simplicity", name, body)
    if kind == "tapscript":
        if not isinstance(body, list):
            raise ValueError("%s.tapscript is not an array" % at)
        items = []
        for i, item in enumerate(body):
            iat = "%s.tapscript[%d]" % (at, i)
            if isinstance(item, str):
                b = unhex(item)
                if not b:
                    raise ValueError("%s: empty" % iat)
                items.append(("bytes", b))
            elif isinstance(item, dict) and len(item) == 1:
                (k, p), = item.items()
                if k not in ("push", "num"):
                    raise ValueError("%s: unknown field %s" % (iat, k))
                if not isinstance(p, str):
                    raise ValueError("%s.%s is not a string" % (iat, k))
                items.append((k, p))
            else:
                raise ValueError('%s: an item is hex, {"push": P} or {"num": P}' % iat)
        return ("tapscript", name, items)
    if not isinstance(body, list) or not all(isinstance(x, str) for x in body):
        raise ValueError("%s.data is not an array of names" % at)
    return ("data", name, list(body))


def _leaves(node, depth=0):
    """The leaves, depth-first, left before right, with their depths. A tree is
    at most 128 deep, so this recursion is too."""
    _charge()
    if node[0] == "branch":
        return _leaves(node[1], depth + 1) + _leaves(node[2], depth + 1)
    return [(node, depth)]


def model(d):
    """The tree a descriptor of any version describes. A version 1 template
    is branch(program, params): its program the leaf "program", its parameters
    in order the data leaf "params", and every path but the key path a spend
    of the program."""
    t = d["template"]
    if d["descriptor"] == 3:
        return _model3(t, _node3(t["tree"], 0, "template.tree"))
    if d["descriptor"] == 1:
        prog = dict(t["program"], max_cost_wu=0)
        paths = [dict(p, leaf=V1_PROGRAM_LEAF) if p["name"] != t.get("key_path") else dict(p)
                 for p in t["paths"]]
        return {"internal_key": t["internal_key"], "key_path": t.get("key_path"),
                "params": t["params"], "slots": [], "budget": dict(SEQUENTIA_BUDGET),
                "tree": ("branch", ("simplicity", V1_PROGRAM_LEAF, prog),
                         ("data", V1_DATA_LEAF, [p["name"] for p in t["params"]])),
                "paths": paths}
    return {"internal_key": t["internal_key"], "key_path": t.get("key_path"),
            "params": t["params"], "slots": t["slots"], "budget": t["budget"],
            "tree": _node(t["tree"], 0, "template.tree"), "paths": t["paths"]}


def _field(m, name):
    for p in m["params"]:
        if p["name"] == name:
            return p, False
    for p in m["slots"]:
        if p["name"] == name:
            return p, True
    return None, None


def _bad_name(s):
    return not s or not _printable(s)


def _source_name_ok(s):
    """A file in the descriptor's own directory: letters, digits, _ and -, then .simf."""
    stem = s[:-5] if s.endswith(".simf") else ""
    return bool(stem) and all(c.isascii() and (c.isalnum() or c in "_-") for c in stem)


def check_model(m):
    """Every rule a reader checks without a compiler."""
    fields = {p["name"]: (p, False) for p in m["params"]}
    fields.update({p["name"]: (p, True) for p in m["slots"]})
    _charge(len(m["params"]) + len(m["slots"]))
    unhex(m["internal_key"], 32)
    _lift_x(int(m["internal_key"], 16))
    nums = m["internal_key"] == NUMS_KEY
    if nums and m["key_path"] is not None:
        raise ValueError("key_path is declared, but the internal key is the NUMS key")
    if not nums:
        if m["key_path"] is None:
            raise ValueError("the internal key is not the NUMS key and the template declares no key path")
        _charge(len(m["paths"]))
        if m["key_path"] not in [p["name"] for p in m["paths"]]:
            raise ValueError("key_path %s is not one of the template's paths" % m["key_path"])
    names = set()
    for kind, group in (("parameter", m["params"]), ("slot", m["slots"])):
        for p in group:
            _charge(1 + len(p["name"]))
            if _bad_name(p["name"]):
                raise ValueError("%s name %r is empty or not printable" % (kind, p["name"]))
            if p["name"] in names:
                raise ValueError("%s %s is named twice" % (kind, p["name"]))
            names.add(p["name"])
            if p["type"] not in WIDTHS:
                raise ValueError("%s %s: type %s is not allowed" % (kind, p["name"], p["type"]))
            if p["role"] not in ROLES:
                raise ValueError("%s %s: role %s is not allowed" % (kind, p["name"], p["role"]))
            if p["role"] == "pubkey" and p["type"] != "Pubkey":
                raise ValueError("%s %s: a pubkey is of type Pubkey" % (kind, p["name"]))
            if p["role"] == "sequence" and p["type"] != "u32":
                raise ValueError("%s %s: a sequence is of type u32" % (kind, p["name"]))
    leaf_names, used, spendable = set(), set(), set()
    for (kind, name, body), depth in _leaves(m["tree"]):
        _charge()
        if depth > MAX_TREE_DEPTH:
            raise ValueError("leaf %s is deeper than %d" % (name, MAX_TREE_DEPTH))
        if _bad_name(name):
            raise ValueError("leaf name %r is empty or not printable" % name)
        if name in leaf_names:
            raise ValueError("leaf %s is named twice" % name)
        leaf_names.add(name)
        if kind == "data":
            if not body:
                raise ValueError("data leaf %s commits to nothing" % name)
            for v in body:
                _charge()
                if v not in fields:
                    raise ValueError("data leaf %s: %s is no parameter or slot" % (name, v))
                used.add(v)
        elif kind == "tapscript":
            spendable.add(name)
            if not body:
                raise ValueError("tapscript leaf %s is empty" % name)
            for k, p in body:
                _charge()
                if k == "bytes":
                    continue
                param, is_slot = fields.get(p, (None, None))
                if param is None:
                    raise ValueError("tapscript leaf %s: %s is no parameter" % (name, p))
                if is_slot:
                    raise ValueError("tapscript leaf %s: %s is a slot; a script holds parameters only" % (name, p))
                if k == "push" and WIDTHS[param["type"]] < 2:
                    raise ValueError("tapscript leaf %s: push %s is one byte; use num" % (name, p))
                if k == "num" and WIDTHS[param["type"]] > 8:
                    raise ValueError("tapscript leaf %s: num %s is wider than 8 bytes" % (name, p))
                used.add(p)
        else:
            spendable.add(name)
            wnames = set()
            for w in body["witness"]:
                _charge()
                if _bad_name(w["name"]) or w["name"] in wnames:
                    raise ValueError("leaf %s: witness %r is empty, not printable or named twice" % (name, w["name"]))
                wnames.add(w["name"])
                _check_witness(m, name, w)
            if not _source_name_ok(body["source"]):
                raise ValueError("leaf %s: source %r is not a file name of the form <name>.simf beside the descriptor"
                                 % (name, body["source"]))
            unhex(body["cmr"], 32)
            unhex(body["source_sha256"], 32)
    for p in m["params"] + m["slots"]:
        _charge()
        if p["name"] not in used:
            raise ValueError("%s is in no leaf, so it does not change the output" % p["name"])
    if not m["paths"]:
        raise ValueError("the template has no path")
    pnames, covered = set(), set()
    for p in m["paths"]:
        _charge()
        if _bad_name(p["name"]) or p["name"] in pnames:
            raise ValueError("path name %r is empty, not printable or used twice" % p["name"])
        pnames.add(p["name"])
        is_key = m["key_path"] == p["name"]
        if "leaf" in p and is_key:
            raise ValueError("path %s: the key path spends no leaf" % p["name"])
        if "leaf" not in p and not is_key:
            raise ValueError("path %s names no leaf" % p["name"])
        if "leaf" in p:
            if p["leaf"] not in spendable:
                raise ValueError("path %s: %s is not a Simplicity or tapscript leaf" % (p["name"], p["leaf"]))
            covered.add(p["leaf"])
    for l in sorted(spendable - covered):
        raise ValueError("leaf %s is spendable and no path describes it" % l)


def _check_witness(m, leaf, w):
    src = w["source"]
    if src == "spender":
        return
    for prefix, group, kind in (("param:", m["params"], "parameter"), ("slot:", m["slots"], "slot")):
        if src.startswith(prefix):
            name = src[len(prefix):]
            for p in group:
                if p["name"] == name:
                    if p["type"] != w["type"]:
                        raise ValueError("leaf %s: witness %s: type %s is not the %s's %s"
                                         % (leaf, w["name"], w["type"], kind, p["type"]))
                    return
            raise ValueError("leaf %s: witness %s: %s is no %s" % (leaf, w["name"], name, kind))
    if src.startswith("signature:sig_all_hash:"):
        name = src[len("signature:sig_all_hash:"):]
        for p in m["params"]:
            if p["name"] == name:
                if p["type"] != "Pubkey" or w["type"] != "Signature":
                    raise ValueError("leaf %s: witness %s: a signature is of type Signature, by a Pubkey parameter"
                                     % (leaf, w["name"]))
                return
        raise ValueError("leaf %s: witness %s: %s is no parameter" % (leaf, w["name"], name))
    raise ValueError("leaf %s: witness %s: source %s is not one the specification lists" % (leaf, w["name"], src))


def check_descriptor(descriptor):
    """Refuse a descriptor whose shape is not its version's, that holds a number
    other than an integer in [0, 2^53), text that is not printable ASCII in its
    template, a template hash that does not match, or a tree, parameter, slot or
    path that breaks a rule of the specification."""
    with _simplicity().reading():
        _check_descriptor(descriptor)


def _check_descriptor(descriptor):
    version = descriptor.get("descriptor") if isinstance(descriptor, dict) else None
    if type(version) is int and version == 3:
        # Version 3 bounds the value it is given before anything walks it.
        check_v3(descriptor)
        return
    _integers(descriptor, "descriptor")
    if type(version) is not int or version not in (1, 2, 3):
        raise ValueError("descriptor version %r is not 1, 2 or 3" % (version,))
    _check(descriptor, _descriptor_shape(_TEMPLATE_V1 if version == 1 else _TEMPLATE_V2), "descriptor")
    t = descriptor["template"]
    _ascii(t, "template")
    if version == 1 and t["layout"] != "fixed-root":
        raise ValueError("layout %s is not fixed-root" % t["layout"])
    if template_hash(t) != descriptor["template_hash"]:
        raise ValueError("template_hash does not match the template")
    for c in descriptor["chains"]:
        if c["genesis"] is not None:
            unhex(c["genesis"], 32)
    check_model(model(descriptor))


def _no_repeats(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("field %s appears twice" % k)
        out[k] = v
    return out


def check_json_depth(text):
    """Refuse JSON text that nests arrays and objects deeper than MAX_JSON_DEPTH."""
    _charge(len(text))
    depth, in_string, escaped = 0, False, False
    for c in text:
        if in_string:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("the JSON nests deeper than %d levels" % MAX_JSON_DEPTH)
        elif c in "]}":
            depth = max(depth - 1, 0)


def parse_json(text):
    """JSON text, refusing nesting deeper than MAX_JSON_DEPTH, a non-integer
    number, and an object that names one field twice, which readers would each
    resolve their own way."""
    check_json_depth(text)
    _charge(len(text))

    def no_float(s):
        raise ValueError("%s is not an integer in [0, 2^53)" % s)
    return json.loads(text, parse_float=no_float, parse_constant=no_float, object_pairs_hook=_no_repeats)


def loads(text):
    """Read a descriptor from JSON text, refusing what check_descriptor refuses.
    A file of any version is at most 512 KiB; one of version 3 at most
    MAX_FILE_BYTES_V3. One reading: the text, its parse and its checks."""
    with _simplicity().reading():
        size = len(text.encode())
        if size > MAX_FILE_BYTES:
            raise ValueError("the file is %d bytes, more than the limit of %d" % (size, MAX_FILE_BYTES))
        d = parse_json(text)
        if isinstance(d, dict) and d.get("descriptor") == 3 and size > MAX_FILE_BYTES_V3:
            raise ValueError("the file is %d bytes, more than the limit of %d" % (size, MAX_FILE_BYTES_V3))
        check_descriptor(d)
        return d


def unhex(s, width=None):
    """Lowercase hex, of exactly `width` bytes when given: its characters
    checked, then its width, and only then decoded, charged by its length."""
    if not isinstance(s, str):
        raise ValueError("not lowercase hex")
    _charge(len(s))
    if len(s) % 2 or any(c not in "0123456789abcdef" for c in s):
        raise ValueError("not lowercase hex")
    if width is not None and len(s) // 2 != width:
        raise ValueError("%d bytes where %d are needed" % (len(s) // 2, width))
    return bytes.fromhex(s)


def sha256(b):
    return hashlib.sha256(b).digest()


def tagged(tag, msg):
    t = sha256(tag.encode())
    return sha256(t + t + msg)


def canonical_json(value):
    """Object keys sorted, no whitespace. Templates are printable ASCII."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def template_hash(template):
    text = canonical_json(template)
    _charge(len(text))
    return sha256(text.encode()).hex()


def _check_role_value(role, b):
    if role == "pubkey":
        _lift_x(int.from_bytes(b, "big"))
    elif role == "sequence":
        v = int.from_bytes(b, "big")
        if v & ~SEQUENCE_BITS:
            raise ValueError("sequence %#010x sets a bit outside the type flag and the 16-bit lock" % v)


def _value(m, values, name):
    _charge(len(m["params"]) + len(m["slots"]))
    p, _ = _field(m, name)
    try:
        b = unhex(values[name], WIDTHS[p["type"]])
        _check_role_value(p["role"], b)
    except ValueError as e:
        raise ValueError("%s: %s" % (name, e))
    return b


def param_bytes(template, params):
    """The data leaf's bytes of a version 1 template."""
    if len(params) != len(template["params"]):
        raise ValueError("%d parameters given, the template has %d" % (len(params), len(template["params"])))
    out = b""
    for p in template["params"]:
        if p["name"] not in params:
            raise ValueError("parameter %s is missing" % p["name"])
        try:
            out += unhex(params[p["name"]], WIDTHS[p["type"]])
        except ValueError as e:
            raise ValueError("parameter %s: %s" % (p["name"], e))
    return out


def script_num(v):
    """A minimal push of v as a script number."""
    if v == 0:
        return b"\x00"
    if v <= 16:
        return bytes([0x50 + v])
    b = v.to_bytes((v.bit_length() + 7) // 8, "little")
    if b[-1] & 0x80:
        b += b"\x00"
    return bytes([len(b)]) + b


def compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def _mul(k, pt):
    acc = None
    while k:
        if k & 1:
            acc = _add(acc, pt)
        pt = _add(pt, pt)
        k >>= 1
    return acc


def _lift_x(x):
    if x >= P:
        raise ValueError("not a point")
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    if (y * y - x ** 3 - 7) % P:
        raise ValueError("not a point")
    return (x, y if y % 2 == 0 else P - y)


_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def segwit_v1_address(hrp, program):
    """bech32m (BIP350), witness version 1."""
    data, acc, bits = [1], 0, 0
    for b in program:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(hrp_exp + data + [0] * 6) ^ 0x2BC830A3
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in data + checksum)


def derive_tree(m, params, slots):
    """Every leaf hash, control block, script and data of an instance, its
    Merkle root, tweak, output key and parity, and its scriptPubKey."""
    if set(params) != {p["name"] for p in m["params"]}:
        raise ValueError("parameters given %s, the template has %s"
                         % (sorted(params), [p["name"] for p in m["params"]]))
    if set(slots) != {p["name"] for p in m["slots"]}:
        raise ValueError("slots given %s, the template has %s" % (sorted(slots), [p["name"] for p in m["slots"]]))
    _charge(len(params) + len(slots) + len(m["params"]) + len(m["slots"]))
    values = dict(params, **slots)
    leaves, scripts = {}, []

    def walk(node):
        """The node's hash, and the (name, path) of each spendable leaf below it,
        each path the sibling hashes from that leaf up to this node."""
        _charge()
        if node[0] == "branch":
            a, la = walk(node[1])
            b, lb = walk(node[2])
            _charge(len(la) + len(lb))
            h = tagged("TapBranch/elements", min(a, b) + max(a, b))
            return h, [(n, path + [b]) for n, path in la] + [(n, path + [a]) for n, path in lb]
        kind, name, body = node
        if kind == "data":
            data = b"".join(_value(m, values, v) for v in body)
            _charge(2 * len(data))
            h = tagged("TapData", data)
            leaves[name] = {"hash": h.hex(), "data": data.hex()}
            return h, []
        if kind == "simplicity":
            script, version = unhex(body["cmr"], 32), LEAF_VERSION_SIMPLICITY
        else:
            script, version = b"", LEAF_VERSION_TAPSCRIPT
            for k, item in body:
                _charge(1 + (len(item) if k == "bytes" else 0))
                if k == "bytes":
                    script += item
                elif k == "push":
                    b = _value(m, values, item)
                    script += bytes([len(b)]) + b
                else:
                    script += script_num(int.from_bytes(_value(m, values, item), "big"))
        h = tagged("TapLeaf/elements", bytes([version]) + compact_size(len(script)) + script)
        scripts.append((name, version, script))
        leaves[name] = {"hash": h.hex()}
        if kind == "tapscript":
            leaves[name]["script"] = script.hex()
        return h, [(name, [])]

    root, paths = walk(m["tree"])
    first = {}
    for a, va, sa in scripts:
        _charge(1 + len(sa))
        if (va, sa) in first:
            raise ValueError("leaves %s and %s are one script at one leaf version" % (first[(va, sa)], a))
        first[(va, sa)] = a
    internal = unhex(m["internal_key"], 32)
    tweak = tagged("TapTweak/elements", internal + root)
    q = _add(_lift_x(int.from_bytes(internal, "big")), _mul(int.from_bytes(tweak, "big") % N, G))
    output_key = q[0].to_bytes(32, "big")
    parity = q[1] & 1
    versions = {name: v for name, v, _ in scripts}
    for name, path in paths:
        _charge(33 + 32 * len(path))
        leaves[name]["control_block"] = (bytes([versions[name] | parity]) + internal + b"".join(path)).hex()
    return {
        "leaves": leaves,
        "merkle_root": root.hex(),
        "tweak": tweak.hex(),
        "output_key": output_key.hex(),
        "output_key_parity": parity,
        "script_pubkey": "5120" + output_key.hex(),
    }


def derive(descriptor, params, slots=None):
    """An instance's output. For a version 1 descriptor, the fields of a
    version 1 vector; for version 2, those of a version 2 vector."""
    check_descriptor(descriptor)
    m = model(descriptor)
    x = derive_tree(m, params, slots or {})
    address = {c["name"]: segwit_v1_address(c["bech32_hrp"], bytes.fromhex(x["output_key"]))
               for c in descriptor["chains"]}
    if descriptor["descriptor"] == 1:
        return {
            "param_bytes": param_bytes(descriptor["template"], params).hex(),
            "data_leaf": x["leaves"][V1_DATA_LEAF]["hash"],
            "program_leaf": x["leaves"][V1_PROGRAM_LEAF]["hash"],
            "merkle_root": x["merkle_root"],
            "tweak": x["tweak"],
            "output_key": x["output_key"],
            "output_key_parity": x["output_key_parity"],
            "script_pubkey": x["script_pubkey"],
            "address": address,
        }
    return dict(x, address=address)


# ---- Descriptor version 3 ---------------------------------------------------
#
# A version 3 template carries each Simplicity program compiled. The reader
# decodes it with sequentia_simplicity (written from the node's C library) and
# checks its root, the types of its witness nodes and its cost bound, and the
# rules on names, paths, signers, tapscript stacks and continues. Every check
# runs in the order the other readers run it, and every loop charges the
# reading's allowance by its trip count (sequentia_simplicity.step).

# The stated limits (docs/descriptor.md, Limits): the same in every reader.
MAX_FILE_BYTES = 512 * 1024          # a file of any version
MAX_FILE_BYTES_V3 = 144 * 1024       # a version 3 file
MAX_PROGRAM_BYTES = 32 * 1024
MAX_PROGRAMS_BYTES = 64 * 1024
MAX_WITNESSES = 256
MAX_ARRAY = 256
MAX_TAPSCRIPT_ITEM = 80
MAX_ANNEX = 100000
MAX_WITNESS_DATA = (1 << 21) // 8
MAX_CONTROL_BLOCK = 33 + 32 * 128
# The most bits a walk reads in all, each reached node's bits counted once for
# every name that reads it: a spend may merge witness nodes the template keeps
# apart (every witness node has one commitment root, and consensus accepts
# it); honest reads total at most 2^18 bits.
MAX_WALK_BITS = 1 << 21
ONE_KEY_ROOT = "c1a71ea2b1ccb88c315419a16ab142eab3864976863ee3c23ccb6bcaeee546fa"
FORMS = ("key-alone-tapscript", "key-alone-simplicity", "lock-time-then-key", "relative-lock-then-key")


_S_MODULE = []


def _simplicity():
    if not _S_MODULE:
        import importlib
        import os
        import sys
        here = os.path.dirname(os.path.abspath(__file__))
        if here not in sys.path:
            sys.path.insert(0, here)
        _S_MODULE.append(importlib.import_module("sequentia_simplicity"))
    return _S_MODULE[0]


def _level():
    """One step, and one level of a recursive walk over a written type on the
    reading's depth gauge (64 levels at most). A written type is at most 64
    levels (refused at parsing), and each level costs at most two Python
    frames here (a walk and its fold over at most log2(256) halves, which a
    type within 512 leaves keeps to 9 in all), so a walk takes at most about
    140 frames, well under Python's default limit of 1,000."""
    S = _simplicity()
    S.step()
    return S.deeper("written")


def _container(t):
    """Whether a written type holds parts: a level of a walk over it. A
    leaf's level is the walk that reads or writes its value."""
    return t[0] in ("either", "option", "array") or t[0] == "tuple" and bool(t[1])


class _NoLevel:
    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def _level_of(t):
    """_level() for a container, a step alone for a leaf."""
    if _container(t):
        return _level()
    _charge()
    return _NoLevel()


def _is_budget_refusal(e):
    """Whether a refusal is the allowance's or the gauge's: the reading's own,
    which no caller may read as anything else."""
    m = str(e)
    return "steps, over the limit of" in m or "the reading nests more than" in m


# Types: ("word", n), ("bool",), ("Pubkey",), ("Signature",),
# ("tuple", [..]), ("either", a, b), ("option", a), ("array", a, n).

_WORDS = [("u256", 256), ("u128", 128), ("u64", 64), ("u32", 32), ("u16", 16), ("u8", 8),
          ("u4", 4), ("u2", 2), ("u1", 1)]

MAX_TYPE_LEAVES = 512
# The most levels a written type may have: a type with no brackets is level
# 1, any other one more than its deepest part.
MAX_TYPE_LEVELS = 64


def parse_type(s):
    """A witness type of the grammar; no whitespace anywhere."""
    pos = [0]

    def bad():
        _charge(len(s))
        return ValueError("type %r is not in the grammar" % (s,))

    def eat(lit):
        if s.startswith(lit, pos[0]):
            pos[0] += len(lit)
            return True
        return False

    def expect(lit):
        if not eat(lit):
            raise bad()

    def ty(depth):
        _charge()
        if depth > MAX_TYPE_LEVELS:
            _charge(len(s))
            raise ValueError("type %r has more than %d levels, over the limit of %d"
                             % (s, MAX_TYPE_LEVELS, MAX_TYPE_LEVELS))
        with _simplicity().deeper("written"):
            return ty_(depth)

    def ty_(depth):
        for lit, n in _WORDS:
            if eat(lit):
                return ("word", n)
        for lit in ("bool", "Pubkey", "Signature"):
            if eat(lit):
                return (lit,)
        if eat("Either<"):
            a = ty(depth + 1)
            expect(",")
            b = ty(depth + 1)
            expect(">")
            return ("either", a, b)
        if eat("Option<"):
            a = ty(depth + 1)
            expect(">")
            return ("option", a)
        if eat("["):
            a = ty(depth + 1)
            expect(";")
            start = pos[0]
            while pos[0] < len(s) and s[pos[0]] in "0123456789" and pos[0] - start < 5:
                pos[0] += 1
            digits = s[start:pos[0]]
            if not digits or digits[0] == "0" or len(digits) > 4 or not 1 <= int(digits) <= MAX_ARRAY:
                raise bad()
            expect("]")
            return ("array", a, int(digits))
        if eat("("):
            if eat(")"):
                return ("tuple", [])
            first = ty(depth + 1)
            if eat(",)"):
                return ("tuple", [first])
            items = [first]
            while eat(","):
                items.append(ty(depth + 1))
            if len(items) < 2:
                raise bad()
            expect(")")
            return ("tuple", items)
        raise bad()
    with _simplicity().reading():
        t = ty(1)
        if pos[0] != len(s):
            raise bad()
        n = leaf_count(t)
        if n > MAX_TYPE_LEAVES:
            _charge(len(s))
            raise ValueError("type %r has more than %d leaves, over the limit of %d"
                             % (s, MAX_TYPE_LEAVES, MAX_TYPE_LEAVES))
        return t


def leaf_count(t):
    """A type's leaf count: 1 for a word, bool, Pubkey, Signature and (); the
    sum of its elements' for a tuple of two or more; one more than its
    element's for the one-element tuple (T,); n times its element's for
    [T; n]; both arms' for Either; one more than its arm's for Option. Every
    wrapper costs a leaf, so nesting cannot multiply a reading's work without
    multiplying the count. The count stops, and the walk with it, at one past
    MAX_TYPE_LEAVES."""
    with _simplicity().reading():
        return _leaf_count(t)


def _leaf_count(t):
    over = MAX_TYPE_LEAVES + 1
    with _level():
        k = t[0]
        if k == "tuple" and len(t[1]) == 1:
            return min(1 + _leaf_count(t[1][0]), over)
        if k == "tuple":
            n = 0
            for x in t[1]:
                n = min(n + _leaf_count(x), over)
                if n >= over:
                    break
            return n or 1
        if k == "either":
            n = _leaf_count(t[1])
            return over if n >= over else min(n + _leaf_count(t[2]), over)
        if k == "option":
            return min(1 + _leaf_count(t[1]), over)
        if k == "array":
            return min(_leaf_count(t[1]) * t[2], over)
        return 1


def type_text(t):
    with _level():
        return _type_text(t)


def _type_text(t):
    k = t[0]
    if k == "word":
        return "u%d" % t[1]
    if k in ("bool", "Pubkey", "Signature"):
        return k
    if k == "tuple":
        if not t[1]:
            return "()"
        if len(t[1]) == 1:
            return "(%s,)" % type_text(t[1][0])
        return "(%s)" % ",".join(type_text(x) for x in t[1])
    if k == "either":
        return "Either<%s,%s>" % (type_text(t[1]), type_text(t[2]))
    if k == "option":
        return "Option<%s>" % type_text(t[1])
    return "[%s;%d]" % (type_text(t[1]), t[2])


def _fold_split(n):
    p = 1
    while p < n:
        p *= 2
    return n - p // 2


def structure(t, memo=None):
    """The type's structure, as sequentia_simplicity's types. With memo, a
    dict, each written node's structure is computed once (keyed by the node's
    identity, the node kept beside it)."""
    S = _simplicity()
    if memo is not None:
        hit = memo.get(id(t))
        if hit is not None and hit[0] is t:
            return hit[1]
    with _level_of(t):
        return _structure(S, t, memo)


def _structure(S, t, memo):

    def fold(items):
        _charge()
        if len(items) == 1:
            return items[0]
        h = _fold_split(len(items))
        return S.ty("*", fold(items[:h]), fold(items[h:]))

    def fold_same(one, n, done):
        """n copies of one structure: runs of equal length fold alike."""
        _charge()
        if n == 1:
            return one
        if n not in done:
            h = _fold_split(n)
            done[n] = S.ty("*", fold_same(one, h, done), fold_same(one, n - h, done))
        return done[n]
    k = t[0]
    if k == "word":
        r = S.word_type(t[1])
    elif k == "bool":
        r = S.ty("+", S.UNIT, S.UNIT)
    elif k == "Pubkey":
        r = S.word_type(256)
    elif k == "Signature":
        r = S.word_type(512)
    elif k == "tuple":
        r = S.UNIT if not t[1] else fold([structure(x, memo) for x in t[1]])
    elif k == "either":
        r = S.ty("+", structure(t[1], memo), structure(t[2], memo))
    elif k == "option":
        r = S.ty("+", S.UNIT, structure(t[1], memo))
    else:
        r = fold_same(structure(t[1], memo), t[2], {})
    if memo is not None:
        memo[id(t)] = (t, r)
    return r


def value_bits(t, v):
    """A JSON value of a type, as its bits in Simplicity's compact encoding."""
    out = []

    def bad():
        return ValueError("a value is not of type %s" % type_text(t))

    def put(t, v):
        with _level():
            put_(t, v)

    def put_(t, v):
        k = t[0]
        if k == "word" and t[1] <= 4:
            if type(v) is not int or not 0 <= v < 2 ** t[1]:
                raise bad()
            out.extend((v >> i) & 1 for i in range(t[1] - 1, -1, -1))
        elif k in ("word", "Pubkey", "Signature"):
            width = {"Pubkey": 32, "Signature": 64}.get(k) or t[1] // 8
            try:
                b = unhex(v, width)
            except ValueError:
                raise bad()
            _charge(8 * len(b))
            for byte in b:
                out.extend((byte >> i) & 1 for i in range(7, -1, -1))
        elif k == "bool":
            if type(v) is not bool:
                raise bad()
            out.append(1 if v else 0)
        elif k == "tuple" and not t[1]:
            if v is not None:
                raise bad()
        elif k in ("tuple", "array"):
            n = len(t[1]) if k == "tuple" else t[2]
            if not isinstance(v, list) or len(v) != n:
                raise bad()
            for i, x in enumerate(v):
                put(t[1][i] if k == "tuple" else t[1], x)
        else:
            if not isinstance(v, dict) or len(v) != 1:
                raise bad()
            (key, x), = v.items()
            if k == "either" and key in ("left", "right"):
                out.append(0 if key == "left" else 1)
                put(t[1] if key == "left" else t[2], x)
            elif k == "option" and key == "none" and x is None:
                out.append(0)
            elif k == "option" and key == "some":
                out.append(1)
                put(t[1], x)
            else:
                raise bad()
    with _simplicity().reading():
        put(t, v)
        return out


def bits_value(t, bits, at=0):
    """Bits back into the JSON value of a type. Returns (value, next position)."""
    def take(n):
        nonlocal at
        if at + n > len(bits):
            raise ValueError("the bits run out")
        v = bits[at:at + n]
        at += n
        return v

    def to_hex(b):
        _charge(len(b))
        return bytes(int("".join(map(str, b[i:i + 8])), 2) for i in range(0, len(b), 8)).hex()

    def get(t):
        with _level():
            return get_(t)

    def get_(t):
        k = t[0]
        if k == "word" and t[1] <= 4:
            return int("".join(map(str, take(t[1]))), 2)
        if k == "word":
            return to_hex(take(t[1]))
        if k == "Pubkey":
            return to_hex(take(256))
        if k == "Signature":
            return to_hex(take(512))
        if k == "bool":
            return take(1)[0] == 1
        if k == "tuple":
            return None if not t[1] else [get(x) for x in t[1]]
        if k == "array":
            return [get(t[1]) for _ in range(t[2])]
        if k == "either":
            return {"right": get(t[2])} if take(1)[0] else {"left": get(t[1])}
        return {"some": get(t[1])} if take(1)[0] else {"none": None}
    with _simplicity().reading():
        v = get(t)
        return v, at


def b64decode_strict(s):
    """Standard, padded base64, refusing any spelling but the one its bytes
    give; charged by its length twice (the decoding and the re-encoding it is
    compared with)."""
    import base64
    import binascii
    _charge(2 * len(s))
    try:
        b = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("program is not canonical base64")
    if base64.b64encode(b).decode() != s:
        raise ValueError("program is not canonical base64")
    return b


def _fields(v, at, required, optional=()):
    if not isinstance(v, dict):
        raise ValueError("%s is not an object" % at)
    _charge(len(v) + len(required))
    for k in v:
        if k not in required and k not in optional:
            raise ValueError("%s: unknown field %s" % (at, k))
    for k in required:
        if k not in v:
            raise ValueError("%s: missing field %s" % (at, k))
    return v


def _str(o, k, at):
    if not isinstance(o.get(k), str):
        raise ValueError("%s.%s is not a string" % (at, k))
    _charge(len(o[k]))
    return o[k]


def _int(o, k, at):
    if type(o.get(k)) is not int:
        raise ValueError("%s.%s is not an integer" % (at, k))
    return o[k]


def _list(o, k, at):
    if not isinstance(o.get(k), list):
        raise ValueError("%s.%s is not an array" % (at, k))
    return o[k]


def _strings(v, at, what):
    if not isinstance(v, list):
        raise ValueError("%s is not an array" % at)
    for x in v:
        _charge()
        if not isinstance(x, str):
            raise ValueError("%s holds a value that is not %s" % (at, what))
        _charge(len(x))
    return list(v)


def _witness3(w, at, tapscript):
    if tapscript:
        _fields(w, at, ("name", "source"), ("type", "role", "label"))
    else:
        _fields(w, at, ("name", "type", "source"), ("role", "label"))
    if "label" in w:
        _str(w, "label", at)
    for k in ("name",) + ((() if tapscript else ("type",))) + ("source",):
        _str(w, k, at)
    for k in ("type", "role"):
        if k in w:
            _str(w, k, at)
    return w


def _items3(body, at):
    """A tapscript leaf's items, each charged."""
    if not isinstance(body, list):
        raise ValueError("%s is not an array" % at)
    items = []
    for i, item in enumerate(body):
        _charge()
        iat = _At(at, "[%d]" % i)
        if isinstance(item, str):
            try:
                b = unhex(item)
            except ValueError as e:
                raise ValueError("%s: %s" % (iat, e))
            if not b:
                raise ValueError("%s: empty" % iat)
            items.append(("bytes", b))
        elif isinstance(item, dict) and len(item) == 1:
            (k, p), = item.items()
            if not isinstance(p, str):
                raise ValueError("%s.%s is not a string" % (iat, k))
            _charge(len(p))
            if k not in ("push", "num"):
                raise ValueError("%s: unknown field %s" % (iat, k))
            items.append((k, p))
        else:
            raise ValueError('%s: an item is hex, {"push": P} or {"num": P}' % iat)
    return items


def _node3(v, depth, at):
    """A version 3 tree node: ("branch", a, b), ("simplicity", name, leaf),
    ("tapscript", name, (items, witness)), or ("data", name, names)."""
    _charge()
    if depth > MAX_TREE_DEPTH:
        raise ValueError("%s: the tree is deeper than %d" % (at, MAX_TREE_DEPTH))
    if not isinstance(v, dict):
        raise ValueError("%s is not an object" % at)
    if "branch" in v:
        _fields(v, at, ("branch",))
        kids = v["branch"]
        bat = _At(at, ".branch")
        if not isinstance(kids, list) or len(kids) != 2:
            raise ValueError("%s is not an array of two nodes" % bat)
        return ("branch", _node3(kids[0], depth + 1, _At(bat, "[0]")),
                _node3(kids[1], depth + 1, _At(bat, "[1]")))
    _charge(len(v))
    for k in v:
        if k not in ("leaf", "simplicity", "tapscript", "data", "witness"):
            raise ValueError("%s: unknown field %s" % (at, k))
    if "leaf" not in v:
        raise ValueError("%s: missing field leaf" % at)
    kinds = [k for k in ("simplicity", "tapscript", "data") if k in v]
    if len(kinds) != 1:
        raise ValueError("%s: a leaf has exactly one of simplicity, tapscript and data" % at)
    if not isinstance(v["leaf"], str):
        raise ValueError("%s.leaf is not a string" % at)
    name = v["leaf"]
    _charge(len(name))
    if kinds[0] == "simplicity":
        _fields(v, at, ("leaf", "simplicity"))
        sat = _At(at, ".simplicity")
        s = _fields(v["simplicity"], sat, ("program", "cmr", "max_cost_wu", "witness", "witness_nodes"),
                    ("source", "source_sha256", "compiler"))
        if "source" in s:
            if not isinstance(s["source"], str):
                raise ValueError("%s.source is not a string" % sat)
            _charge(len(s["source"]))
            if not _source_name_ok(s["source"]):
                raise ValueError("%s: source %r is not a file name of the form <name>.simf beside the descriptor"
                                 % (sat, s["source"]))
        if "source_sha256" in s:
            try:
                unhex(_str(s, "source_sha256", sat), 32)
            except ValueError as e:
                raise ValueError("%s.source_sha256: %s" % (sat, e))
        if "compiler" in s:
            c = _fields(s["compiler"], _At(sat, ".compiler"), ("name", "version"))
            _str(c, "name", sat)
            _str(c, "version", sat)
        text = _str(s, "program", sat)
        # A program's text is checked against the limit before it is decoded.
        if len(text) > -(-MAX_PROGRAM_BYTES // 3) * 4:
            raise ValueError("%s: the program is more than %d bytes, over the limit of %d"
                             % (sat, MAX_PROGRAM_BYTES, MAX_PROGRAM_BYTES))
        try:
            unhex(_str(s, "cmr", sat), 32)
        except ValueError as e:
            raise ValueError("%s.cmr: %s" % (sat, e))
        try:
            program = b64decode_strict(text)
        except ValueError as e:
            raise ValueError("%s: %s" % (sat, e))
        wlist = _list(s, "witness", sat)
        if len(wlist) > MAX_WITNESSES:
            raise ValueError("leaf %s declares %d witnesses, more than %d" % (name, len(wlist), MAX_WITNESSES))
        wat = _At(sat, ".witness")
        wits = [_witness3(w, _At(wat, "[%d]" % i), False) for i, w in enumerate(wlist)]
        nodes = _strings(s.get("witness_nodes"), _At(sat, ".witness_nodes"), "a name")
        _int(s, "max_cost_wu", sat)
        return ("simplicity", name, {"program": program, "cmr": s["cmr"], "max_cost_wu": s["max_cost_wu"],
                                     "witness": wits, "witness_nodes": nodes})
    if kinds[0] == "tapscript":
        _fields(v, at, ("leaf", "tapscript", "witness"))
        items = _items3(v["tapscript"], _At(at, ".tapscript"))
        wlist = _list(v, "witness", at)
        if len(wlist) > MAX_WITNESSES:
            raise ValueError("leaf %s declares %d witnesses, more than %d" % (name, len(wlist), MAX_WITNESSES))
        wat = _At(at, ".witness")
        wits = [_witness3(w, _At(wat, "[%d]" % i), True) for i, w in enumerate(wlist)]
        return ("tapscript", name, (items, wits))
    _fields(v, at, ("leaf", "data"))
    return ("data", name, _strings(v["data"], _At(at, ".data"), "a name"))


def _path3(p, at):
    _fields(p, at, ("name", "who", "effect"), ("leaf", "select", "signer", "continues"))
    if "select" in p:
        sat = _At(at, ".select")
        s = _fields(p["select"], sat, ("witness", "branch"))
        _strings(s["branch"], _At(sat, ".branch"), "a constructor")
        _str(s, "witness", sat)
    if "continues" in p:
        cat = _At(at, ".continues")
        c = _fields(p["continues"], cat, ("slots",))
        if not isinstance(c["slots"], dict):
            raise ValueError("%s.slots is not an object" % cat)
        for k, x in c["slots"].items():
            _charge()
            if not isinstance(x, str):
                raise ValueError("%s.slots.%s is not a string" % (cat, k))
            _charge(len(k) + len(x))
    for k in ("name", "who", "effect"):
        _str(p, k, at)
    for k in ("leaf", "signer"):
        if k in p:
            _str(p, k, at)
    return p


def _value_bounds(v):
    """A descriptor given as a value rather than as text is held to what a
    file within the limits can hold: at most MAX_JSON_DEPTH levels of arrays
    and objects, and at most MAX_FILE_BYTES_V3 values and bytes of strings and
    keys. Walked without recursion, and stopped as soon as it is over.
    Returns the values and the bytes, which bound every later pass."""
    stack = [(v, 1)]
    values = size = 0
    while stack:
        _charge()
        x, depth = stack.pop()
        values += 1
        if isinstance(x, (list, dict)) and depth > MAX_JSON_DEPTH:
            raise ValueError("the JSON nests deeper than %d levels" % MAX_JSON_DEPTH)
        if isinstance(x, str):
            size += len(x.encode())
        elif isinstance(x, list):
            stack.extend((y, depth + 1) for y in x)
        elif isinstance(x, dict):
            for k, y in x.items():
                size += len(k.encode())
                stack.append((y, depth + 1))
        if values > MAX_FILE_BYTES_V3 or size > MAX_FILE_BYTES_V3:
            raise ValueError("the descriptor holds more than a file of %d bytes can, over the limit of %d"
                             % (MAX_FILE_BYTES_V3, MAX_FILE_BYTES_V3))
    return values, size


def _read3(d):
    """The version 3 file read for its shape: (template, tree, paths)."""
    values, size = _value_bounds(d)
    _integers(d, "descriptor")
    _fields(d, "descriptor", ("descriptor", "template", "template_hash", "chains"), ("measured",))
    t = d["template"]
    _ascii(t, "template")
    if not isinstance(d["template_hash"], str):
        raise ValueError("descriptor.template_hash is not a string")
    cv, cs = _value_bounds(d["chains"])
    _charge(cv + cs)
    _check(d["chains"], _CHAINS, "chains")
    for c in d["chains"]:
        _charge()
        if c["genesis"] is not None:
            unhex(c["genesis"], 32)
    t = _fields(t, "template",
                ("name", "version", "summary", "internal_key", "params", "slots", "budget", "tree", "paths"),
                ("key_path",))
    b = _fields(t["budget"], "template.budget", ("per_witness_byte", "offset", "max"))
    for k in ("per_witness_byte", "offset", "max"):
        _int(b, k, "template.budget")
    for group in ("params", "slots"):
        gat = _At("template", "." + group)
        for i, p in enumerate(_list(t, group, "template")):
            _check(p, _PARAM, _At(gat, "[%d]" % i))
    pat = _At("template", ".paths")
    paths = [_path3(p, _At(pat, "[%d]" % i)) for i, p in enumerate(_list(t, "paths", "template"))]
    _str(t, "name", "template")
    _int(t, "version", "template")
    for k in ("summary", "internal_key"):
        _str(t, k, "template")
    if "key_path" in t:
        _str(t, "key_path", "template")
    tree = _node3(t["tree"], 0, _At("template", ".tree"))
    # The template's canonical text, hashed: charged by the values and bytes
    # it holds before it is written out.
    _charge(values + size)
    if template_hash(t) != d["template_hash"]:
        raise ValueError("template_hash does not match the template")
    return t, tree, paths


def _model3(t, tree):
    def v2(node):
        _charge()
        if node[0] == "branch":
            return ("branch", v2(node[1]), v2(node[2]))
        kind, name, body = node
        if kind == "simplicity":
            return ("simplicity", name, {"cmr": body["cmr"], "witness": [], "source": "program.simf",
                                         "source_sha256": "00" * 32})
        if kind == "tapscript":
            return ("tapscript", name, body[0])
        return node
    _charge(len(t["params"]) + len(t["slots"]) + len(t["paths"]))
    return {"internal_key": t["internal_key"], "key_path": t.get("key_path"), "params": t["params"],
            "slots": t["slots"], "budget": t["budget"], "tree": v2(tree),
            "paths": [{k: p[k] for k in ("name", "who", "effect", "leaf") if k in p} for p in t["paths"]]}


def _name_ok(s):
    return isinstance(s, str) and 1 <= len(s) <= 64 and all(
        c.isascii() and (c.isalnum() or c in "_-") for c in s)


def _check_name(s, what):
    _charge(min(len(s), 65) if isinstance(s, str) else 1)
    if not _name_ok(s):
        raise ValueError("%s name %r is not 1 to 64 of A-Z a-z 0-9 _ -" % (what, s))


def _step(t, c):
    k = t[0]
    if k == "either" and c in ("left", "right"):
        return t[1] if c == "left" else t[2]
    if k == "option" and c == "none" or k == "bool" and c in ("false", "true"):
        return ("tuple", [])
    if k == "option" and c == "some":
        return t[1]
    return None


def _constructors(t):
    return {"either": ("left", "right"), "option": ("none", "some"), "bool": ("false", "true")}.get(t[0])


def _partitions(t, prefixes):
    _charge(max(len(prefixes), 1))
    with _simplicity().deeper("written"):
        return _partitions_(t, prefixes)


def _partitions_(t, prefixes):
    if any(not p for p in prefixes):
        return len(prefixes) == 1
    cs = _constructors(t)
    if cs is None:
        return False
    for c in cs:
        tails = [p[1:] for p in prefixes if p[0] == c]
        nxt = _step(t, c)
        if nxt is None or not tails or not _partitions(nxt, tails):
            return False
    return True


def check_v3(d):
    """Every rule of version 3, the programs included, in one reading."""
    with _simplicity().reading():
        _check_v3(d)


def _check_v3(d):
    S = _simplicity()
    t, tree, paths = _read3(d)
    check_model(_model3(t, tree))
    if t["budget"] != SEQUENTIA_BUDGET:
        raise ValueError("budget %r is not the rule a Sequentia node applies" % (t["budget"],))
    leaves = [n for n, _ in _leaves(tree)]
    # The programs together, before any is decoded.
    together = sum(len(body["program"]) for kind, _, body in leaves if kind == "simplicity")
    if together > MAX_PROGRAMS_BYTES:
        raise ValueError("the programs are %d bytes together, more than the limit of %d"
                         % (together, MAX_PROGRAMS_BYTES))
    named = ([(p["name"], "parameter") for p in t["params"]] + [(p["name"], "slot") for p in t["slots"]]
             + [(p["name"], "path") for p in paths] + [(n[1], "leaf") for n in leaves])
    names = set()
    for n, what in named:
        _check_name(n, what)
        if n in names:
            raise ValueError("%s names two of the template's parameters, slots, paths and leaves" % n)
        names.add(n)
    params = {p["name"]: p for p in t["params"]}
    slots = {p["name"]: p for p in t["slots"]}
    seen = {}
    for kind, lname, body in leaves:
        if kind == "data":
            continue
        tap = kind == "tapscript"
        wits = body[1] if tap else body["witness"]
        if len(wits) > MAX_WITNESSES:
            raise ValueError("leaf %s declares %d witnesses, more than %d" % (lname, len(wits), MAX_WITNESSES))
        by_name = {w["name"]: w for w in wits}
        here = set()
        for w in wits:
            _charge()
            _check_name(w["name"], "witness")
            if w["name"] in here:
                raise ValueError("leaf %s: witness %s is named twice" % (lname, w["name"]))
            here.add(w["name"])
            if "role" in w and w["role"] not in ROLES:
                raise ValueError("leaf %s: witness %s: role %s is not allowed" % (lname, w["name"], w["role"]))
            _check_source3(params, slots, lname, w, by_name, tap)
            src = w["source"]
            if not (src.startswith("param:") or src.startswith("slot:")) and w["name"] in names:
                raise ValueError("leaf %s: witness %s is a name of the template" % (lname, w["name"]))
            key = (w.get("type"), src)
            if w["name"] in seen and seen[w["name"]] != key:
                raise ValueError("witness %s differs between leaves in type or source" % w["name"])
            seen[w["name"]] = key
        if tap:
            items = body[0]
            pushed = set()
            for a, b in zip(items, items[1:]):
                _charge()
                if a[0] == "push" and b[0] == "bytes" and b[1][:1] in (b"\xac", b"\xad", b"\xba"):
                    pushed.add(a[1])
            for w in wits:
                _charge()
                if w["source"].startswith("signature:bip341_default:"):
                    k = w["source"][len("signature:bip341_default:"):]
                    if k not in pushed:
                        raise ValueError("leaf %s: witness %s: %s is not pushed right before a signature opcode"
                                         % (lname, w["name"], k))
    for kind, lname, body in leaves:
        if kind == "simplicity":
            try:
                _check_program(S, body)
            except ValueError as e:
                raise ValueError("leaf %s: %s" % (lname, e))
    by_leaf = {}
    for p in paths:
        _charge()
        if "leaf" in p:
            by_leaf.setdefault(p["leaf"], []).append(p)
        elif any(k in p for k in ("select", "signer", "continues")):
            raise ValueError("path %s: the key path has no select, signer or continues" % p["name"])
    leaf_of = {n[1]: n for n in leaves}
    for lname, ps in by_leaf.items():
        kind, _, body = leaf_of[lname]
        wits = body[1] if kind == "tapscript" else body["witness"]
        by_name = {w["name"]: w for w in wits}
        _check_selects(lname, ps, by_name)
        for p in ps:
            _charge()
            if "signer" in p:
                _check_signer(p, kind, by_name)
            if "continues" in p:
                _check_continues(t, p, by_name)


def _check_source3(params, slots, lname, w, wits, tap):
    def bad(why):
        return ValueError("leaf %s: witness %s: %s" % (lname, w["name"], why))
    src = w["source"]
    if tap:
        if src.startswith("signature:bip341_default:"):
            if "type" in w:
                raise bad("a signature item has no type")
            k = src[len("signature:bip341_default:"):]
            if k not in params or params[k]["type"] != "Pubkey":
                raise bad("%s is no Pubkey parameter" % k)
            return
        if src == "spender":
            ty = w.get("type", "")
            d = ty[6:-1] if ty.startswith("bytes<") and ty.endswith(">") else ""
            if not d or len(d) > 4 or d[0] == "0" or not d.isdigit() or not d.isascii():
                raise bad("type %r is not bytes<n>" % ty)
            if not 1 <= int(d) <= MAX_TAPSCRIPT_ITEM:
                raise bad("bytes<%d> is over the limit of 80 bytes" % int(d))
            return
        raise bad("source %s is not one the specification lists" % src)
    try:
        ty = parse_type(w["type"])
    except ValueError as e:
        raise ValueError("leaf %s: witness %s: %s" % (lname, w["name"], e))
    if w.get("role") == "pubkey" and ty != ("Pubkey",):
        raise bad("a pubkey is of type Pubkey")
    if w.get("role") == "sequence" and ty != ("word", 32):
        raise bad("a sequence is of type u32")
    for prefix, group, kind in (("param:", params, "parameter"), ("slot:", slots, "slot")):
        if src.startswith(prefix):
            n = src[len(prefix):]
            if n not in group:
                raise bad("%s is no %s" % (n, kind))
            if w["name"] != n:
                raise bad("it takes %s%s and so is named %s" % (prefix, n, n))
            if group[n]["type"] != w["type"]:
                raise bad("type %s is not the %s's %s" % (w["type"], kind, group[n]["type"]))
            return
    if src == "spender":
        return
    if src.startswith("signature:sig_all_hash:"):
        if ty != ("Signature",):
            raise bad("a signature is of type Signature, by a Pubkey parameter")
        rest = src[len("signature:sig_all_hash:"):]
        if rest.startswith("spender:"):
            k = rest[len("spender:"):]
            x = wits.get(k)
            if x is None or x["source"] != "spender" or x.get("type") != "Pubkey":
                raise bad("%s is no spender witness of type Pubkey" % k)
            return
        if rest not in params:
            raise bad("%s is no parameter" % rest)
        if params[rest]["type"] != "Pubkey":
            raise bad("a signature is of type Signature, by a Pubkey parameter")
        return
    raise bad("source %s is not one the specification lists" % src)


def _check_program(S, leaf):
    program = leaf["program"]
    try:
        nodes = S.decode(program)
    except S.DecodeError as e:
        if _is_budget_refusal(e) or "over the limit" in str(e) or "more than the limit" in str(e):
            raise ValueError(str(e))
        raise ValueError("the program does not decode: %s" % e)
    cmr = S.root(nodes)
    if cmr != leaf["cmr"]:
        raise ValueError("cmr is %s, the program's commitment root is %s" % (leaf["cmr"], cmr))
    wnodes = S.witness_nodes(nodes)
    if len(wnodes) != len(leaf["witness_nodes"]):
        raise ValueError("witness_nodes lists %d names, the program has %d witness nodes"
                         % (len(leaf["witness_nodes"]), len(wnodes)))
    declared = {w["name"]: w for w in leaf["witness"]}
    written, counts, total = {}, {}, 0
    for i, n in enumerate(leaf["witness_nodes"]):
        _charge()
        if n not in declared:
            raise ValueError("witness_nodes[%d] names %s, which is no declared witness" % (i, n))
        if n not in written:
            t = parse_type(declared[n]["type"])
            written[n] = t
            counts[n] = leaf_count(t)
        total += counts[n]
        if total > MAX_TYPE_LEAVES:
            raise ValueError("the leaf's witness nodes have more than %d leaves in all, over the limit of %d"
                             % (MAX_TYPE_LEAVES, MAX_TYPE_LEAVES))
    structures = {}
    for i, (n, node) in enumerate(zip(leaf["witness_nodes"], wnodes)):
        _charge()
        if n not in structures:
            structures[n] = structure(written[n])
        if structures[n] is not node.target:
            raise ValueError("witness node %d (%s) is of type %s, not the structure of %s"
                             % (i, n, S.structure_brief(node.target), declared[n]["type"]))
    named = set(leaf["witness_nodes"])
    for w in leaf["witness"]:
        _charge()
        src = w["source"]
        if not (src.startswith("param:") or src.startswith("slot:")) and w["name"] not in named:
            raise ValueError("witness %s is declared and names no witness node" % w["name"])
    try:
        wu = -(-S.cost_milli(S.cost_program(nodes)) // 1000)
    except S.DecodeError as e:
        raise ValueError(str(e))
    if wu != leaf["max_cost_wu"]:
        raise ValueError("max_cost_wu is %d, the program's cost bound is %d" % (leaf["max_cost_wu"], wu))


def _check_selects(lname, ps, wits):
    if len(ps) == 1:
        if "select" in ps[0]:
            raise ValueError("path %s: select is refused on a path whose leaf has one path" % ps[0]["name"])
        return
    # The selecting witness's type is read once, whatever the number of paths.
    witness, wtype = None, None
    for p in ps:
        _charge()
        if "select" not in p:
            raise ValueError("path %s: select is required, since leaf %s has more than one path" % (p["name"], lname))
        s = p["select"]
        w = wits.get(s["witness"])
        if w is None or w["source"] != "spender" or "type" not in w:
            raise ValueError("path %s: select names %s, which is no spender witness of leaf %s"
                             % (p["name"], s["witness"], lname))
        if witness is None:
            witness, wtype = s["witness"], parse_type(w["type"])
        elif witness != s["witness"]:
            raise ValueError("leaf %s: its paths select by more than one witness (%s, %s)"
                             % (lname, witness, s["witness"]))
        cur = wtype
        for c in s["branch"]:
            _charge()
            nxt = _step(cur, c)
            if nxt is None:
                raise ValueError("path %s: select step %s does not apply to type %s" % (p["name"], c, type_text(cur)))
            cur = nxt
    if not _partitions(wtype, [p["select"]["branch"] for p in ps]):
        raise ValueError("leaf %s: the paths' selects do not partition the type of %s: some value matches none or two"
                         % (lname, witness))


def _check_signer(p, kind, wits):
    s = p["signer"]
    w = wits.get(s)
    if w is None:
        raise ValueError("path %s: signer %s names no witness of its leaf" % (p["name"], s))
    src = w["source"]
    if kind == "simplicity":
        if not src.startswith("signature:sig_all_hash:"):
            raise ValueError("path %s: signer %s is not a signature witness (signature:sig_all_hash:...)"
                             % (p["name"], s))
        rest = src[len("signature:sig_all_hash:"):]
        if rest.startswith("spender:"):
            k = wits.get(rest[len("spender:"):])
            if k is None or k["source"] != "spender" or k.get("type") != "Pubkey":
                raise ValueError("path %s: signer %s: %s is no spender witness of type Pubkey"
                                 % (p["name"], s, rest[len("spender:"):]))
    elif not src.startswith("signature:bip341_default:"):
        raise ValueError("path %s: signer %s is not a signature item (signature:bip341_default:...)" % (p["name"], s))


def _check_continues(t, p, wits):
    c = p["continues"]["slots"]
    _charge(len(t["slots"]) + len(c))
    want = sorted(s["name"] for s in t["slots"])
    if sorted(c) != want:
        raise ValueError("path %s: continues lists %s; it lists every slot of the template, %s"
                         % (p["name"], sorted(c), want))
    slot_types = {s["name"]: s["type"] for s in t["slots"]}

    def parsed(text):
        """A type the grammar refuses is not the slot's; a refusal by the
        allowance or the gauge is the reading's, and stops it."""
        try:
            return parse_type(text)
        except ValueError as e:
            if _is_budget_refusal(e):
                raise
            return None
    for slot, how in sorted(c.items()):
        _charge()
        if how == "same":
            continue
        if not how.startswith("witness:"):
            raise ValueError("path %s: continues %s: %s is not same or witness:W" % (p["name"], slot, how))
        w = how[len("witness:"):]
        decl = wits.get(w)
        if decl is None:
            raise ValueError("path %s: continues %s: %s is no witness of its leaf" % (p["name"], slot, w))
        sty = slot_types[slot]
        wty = decl.get("type", "")
        same = wty == sty or ("type" in decl and parsed(wty) is not None and parsed(wty) == parsed(sty))
        if not same:
            raise ValueError("path %s: continues %s: witness %s is of type %s, not the slot's %s"
                             % (p["name"], slot, w, wty, sty))


def readable_form(d, leaf, values=None):
    """The form a leaf is read in, or None when it is unreadable.
    values, when given, are the instance's parameter values."""
    with _simplicity().reading():
        t = d["template"]
        tree = _node3(t["tree"], 0, "template.tree")
        params = {p["name"]: p for p in t["params"]}

        def is_key(k):
            return k in params and params[k]["type"] == "Pubkey" and params[k]["role"] == "pubkey"
        found = [n for n, _ in _leaves(tree) if n[1] == leaf]
        if not found:
            return None
        kind, _, body = found[0]
        if kind == "tapscript":
            items = body[0]
            if len(items) == 2 and items[0][0] == "push" and is_key(items[0][1]) and items[1] == ("bytes", b"\xac"):
                return FORMS[0]
            if (len(items) == 4 and items[0][0] == "num" and items[2][0] == "push" and is_key(items[2][1])
                    and items[3] == ("bytes", b"\xac") and items[1][0] == "bytes"):
                p = params.get(items[0][1])
                if p is None or p["type"] != "u32":
                    return None
                if items[1][1] == b"\xb1\x75" and p["role"] in ("height", "time"):
                    if values is not None and p["name"] in values:
                        x = int(values[p["name"]], 16)
                        ok = x != 0 and (x < 500000000 if p["role"] == "height" else x >= 500000000)
                        if not ok:
                            return None
                    return FORMS[2]
                if items[1][1] == b"\xb2\x75" and p["role"] == "sequence":
                    return FORMS[3]
            return None
        if kind == "simplicity":
            if body["cmr"] != ONE_KEY_ROOT:
                return None

            def sibling(n):
                if n[0] != "branch":
                    return None
                a, b = n[1], n[2]
                if a[0] != "branch" and a[1] == leaf:
                    return b
                if b[0] != "branch" and b[1] == leaf:
                    return a
                return sibling(a) or sibling(b)
            s = sibling(tree)
            if s is not None and s[0] == "data" and len(s[2]) == 1 and is_key(s[2][0]):
                return FORMS[1]
        return None


def _compact_len(n):
    return 1 if n < 0xFD else 3 if n <= 0xFFFF else 5 if n <= 0xFFFFFFFF else 9


def stack_size(items):
    return _compact_len(len(items)) + sum(_compact_len(len(i)) + len(i) for i in items)


def _earned(size):
    b = SEQUENTIA_BUDGET
    return min(b["per_witness_byte"] * size + b["offset"], b["max"])


def stack_budget(items):
    return _earned(stack_size(items))


def _annex_len(sizes, cost_wu):
    """The length of the annex a stack of items of these sizes needs, worked
    out from the sizes alone: None when it needs none."""
    _charge(len(sizes))
    base = _compact_len(len(sizes)) + sum(_compact_len(n) + n for n in sizes)
    if _earned(base) >= cost_wu:
        return None
    growth = _compact_len(len(sizes) + 1) - _compact_len(len(sizes))

    def covers(n):
        return _earned(base + growth + _compact_len(n) + n) >= cost_wu
    if not covers(MAX_ANNEX):
        raise ValueError("a cost of %d weight units needs an annex longer than %d bytes" % (cost_wu, MAX_ANNEX))
    b = SEQUENTIA_BUDGET
    need = -(-max(cost_wu - b["offset"], 0) // b["per_witness_byte"])
    n = min(max(need - base - growth - 9, 1), MAX_ANNEX)
    while n > 1 and covers(n - 1):
        _charge()
        n -= 1
    while not covers(n) and n < MAX_ANNEX:
        _charge()
        n += 1
    _charge(n)
    return n


def annex_for(items, cost_wu):
    """None when the stack covers the cost, else the smallest annex (0x50, then
    zeros) that does, its length worked out from the sizes alone."""
    n = _annex_len([len(i) for i in items], cost_wu)
    return None if n is None else b"\x50" + bytes(n - 1)


def _check_stack(stack):
    """The sizes of a Simplicity spend's stack items, checked before anything
    loops over them: exactly four (witness data, pruned program, root,
    control block), or five when the fifth is an annex (0x50 first)."""
    if not (len(stack) == 4 or len(stack) == 5 and stack[4][:1] == b"\x50"):
        raise ValueError("the spend's stack is not a Simplicity spend's")
    if len(stack) == 5 and len(stack[4]) > MAX_ANNEX:
        raise ValueError("the spend's annex is %d bytes, more than the limit of %d" % (len(stack[4]), MAX_ANNEX))
    witness, program, root, control = stack[:4]
    if len(witness) > MAX_WITNESS_DATA:
        raise ValueError("the spend's witness data is %d bytes, more than the limit of %d"
                         % (len(witness), MAX_WITNESS_DATA))
    if len(program) > MAX_PROGRAM_BYTES:
        raise ValueError("the program is %d bytes, more than the limit of %d" % (len(program), MAX_PROGRAM_BYTES))
    if len(root) != 32:
        raise ValueError("the spend's root is %d bytes, not 32" % len(root))
    if len(control) > MAX_CONTROL_BLOCK or len(control) < 33 or (len(control) - 33) % 32:
        raise ValueError("the spend's control block is %d bytes, not 33 and 32 per level up to %d"
                         % (len(control), MAX_CONTROL_BLOCK))
    return witness, program, root, control


def _decode_or(S, prefix, program, **kw):
    """Decodes, a refusal said with prefix; a refusal by the allowance or the
    gauge said as it is."""
    try:
        return S.decode(program, **kw)
    except S.DecodeError as e:
        if _is_budget_refusal(e):
            raise ValueError(str(e))
        raise ValueError("%s%s" % (prefix, e))


def pruned_cost(witness, program):
    """A spend's pruned program's cost bound, from its types alone; its
    witness data is then read, and must be the program's."""
    S = _simplicity()
    with S.reading():
        if len(witness) > MAX_WITNESS_DATA:
            raise ValueError("the spend's witness data is %d bytes, more than the limit of %d"
                             % (len(witness), MAX_WITNESS_DATA))
        nodes = _decode_or(S, "the pruned program does not decode: ", program, spend=True)
        cost = S.cost_milli(nodes)
        try:
            S.read_witness(nodes, witness)
        except S.DecodeError as e:
            if _is_budget_refusal(e):
                raise ValueError(str(e))
            raise ValueError("the pruned program does not decode: %s" % e)
        return cost


def walk_stack(d, params, slots, stack):
    """Reads a spend of an instance. stack: witness values, pruned
    program, root, control block (bytes), then an annex if any. Returns the
    leaf's name and the values of the witnesses the spend reached."""
    S = _simplicity()
    with S.reading():
        return _walk_stack(S, d, params, slots, stack)


def _walk_stack(S, d, params, slots, stack):
    witness, program, root, control = _check_stack(stack)
    t = d["template"]
    tree = _node3(t["tree"], 0, "template.tree")
    x = derive_tree(_model3(t, tree), params, slots)
    # The root and the control block, hexed once each and compared per leaf.
    _charge(len(root) + len(control))
    root_hex, control_hex = root.hex(), control.hex()
    for (kind, name, body), _ in _leaves(tree):
        _charge()
        if kind != "simplicity":
            continue
        _charge(len(control_hex) + len(root_hex))
        if x["leaves"][name].get("control_block") == control_hex and root_hex == body["cmr"]:
            return name, _walk(S, body, witness, program, stack[:4])
    raise ValueError("the spend's leaf is not a Simplicity leaf of the instance")


def walk(leaf, witness, program):
    """Walks a leaf's program and a spend's pruned program (no stack)."""
    S = _simplicity()
    with S.reading():
        if len(witness) > MAX_WITNESS_DATA:
            raise ValueError("the spend's witness data is %d bytes, more than the limit of %d"
                             % (len(witness), MAX_WITNESS_DATA))
        return _walk(S, leaf, witness, program, None)


def _walk(S, leaf, witness, program, stack):
    """Cheap checks first: the pruned program is decoded without its witness
    data, its root compared with the leaf's, its positions walked against the
    template's, each reached witness node's type checked against the written
    one, and (given the stack) its cost checked against what the largest
    annex buys, all before a single value is read."""
    template = _decode_or(S, "the template's program does not decode: ", leaf["program"])
    pruned = _decode_or(S, "the pruned program does not decode: ", program, spend=True)
    _charge(64)
    if S.root(pruned) != leaf["cmr"]:
        raise ValueError("the pruned program's root is %s, not the leaf's cmr %s" % (S.root(pruned), leaf["cmr"]))
    try:
        reached = S.walk(template, pruned)
    except S.DecodeError as e:
        raise ValueError(str(e))
    declared = {w["name"]: w for w in leaf["witness"]}
    written = {}
    for k in sorted(reached):
        _charge()
        name = leaf["witness_nodes"][k]
        if name not in written:
            ty = parse_type(declared[name]["type"])
            written[name] = (ty, {})
    for k in sorted(reached):
        name = leaf["witness_nodes"][k]
        ty, memo = written[name]
        for node in reached[k]:
            _charge()
            if not narrows(node.target, structure(ty, memo)):
                raise ValueError("witness %s is of type %s in the spend, which does not narrow the structure of %s"
                                 % (name, S.structure_brief(node.target), declared[name]["type"]))
    read_bits = 0
    for k in sorted(reached):
        for node in reached[k]:
            _charge()
            read_bits += S.bit_width(node.target)
    if read_bits > MAX_WALK_BITS:
        raise ValueError("the walk reads %d bits, each node once for every name that reads it, more than the limit "
                         "of %d" % (read_bits, MAX_WALK_BITS))
    if stack is not None:
        cost = -(-S.cost_milli(pruned) // 1000)
        try:
            _annex_len([len(i) for i in stack], cost)
        except ValueError:
            raise ValueError("the spend's pruned cost, %d weight units, is more than its stack and an annex of %d bytes "
                             "buy, over the limit" % (cost, MAX_ANNEX))
    try:
        S.read_witness(pruned, witness)
    except S.DecodeError as e:
        if _is_budget_refusal(e):
            raise ValueError(str(e))
        raise ValueError("the pruned program does not decode: %s" % e)
    out = {}
    for k in sorted(reached):
        name = leaf["witness_nodes"][k]
        ty, memo = written[name]
        for node in reached[k]:
            _charge()
            v, at = read_under(ty, node.target, node.value, 0, memo)
            if at != len(node.value):
                raise ValueError("witness %s's value is not of its type's width" % name)
            if name in out:
                joined = _join(out[name], v)
                if joined is _CONFLICT:
                    raise ValueError("witness %s carries two values in one spend" % name)
                v = joined
            out[name] = v
    return out


ABSENT = {"absent": None}
_CONFLICT = object()
UNIT_PART = "the reading needs a value from a part that is unit in the spend"


def _is_absent(v):
    return v == ABSENT


def _holds_absent(v):
    """A walk over a value of a written type's shape (at most 64 levels)."""
    with _level():
        if _is_absent(v):
            return True
        if isinstance(v, list):
            return any(_holds_absent(x) for x in v)
        if isinstance(v, dict):
            return any(_holds_absent(x) for x in v.values())
        return False


def _join(a, b):
    """Two readings of one name joined: a part one does not carry is taken
    from the other; _CONFLICT when they disagree on a part both carry. A walk
    over two values of one written type's shape."""
    with _level():
        if _is_absent(a):
            return b
        if _is_absent(b):
            return a
        if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
            parts = []
            for x, y in zip(a, b):
                p = _join(x, y)
                if p is _CONFLICT:
                    return _CONFLICT
                parts.append(p)
            return parts
        if isinstance(a, dict) and isinstance(b, dict) and len(a) == 1 and list(a) == list(b):
            (k, x), = a.items()
            p = _join(x, b[k])
            return _CONFLICT if p is _CONFLICT else {k: p}
        return a if a == b and type(a) is type(b) else _CONFLICT


def narrows(s, t):
    """Whether a spend's type s narrows a declared structure t: equal; unit in
    the spend; unit in the declaration, whatever the spend's; or both sums, or
    both products, part by part."""
    # Each pair of parts is looked at once: the types are shared, and walking
    # them as trees could take time exponential in their size.
    seen = set()
    stack = [(s, t)]
    while stack:
        _charge()
        a, b = stack.pop()
        if a is b or a[0] == "1" or b[0] == "1" or (id(a), id(b)) in seen:
            continue
        seen.add((id(a), id(b)))
        if a[0] != b[0] or a[0] not in "+*":
            return False
        stack.append((a[2], b[2]))
        stack.append((a[1], b[1]))
    return True


def _skip(s, bits, at):
    """Skips a value of the spend's type s, as the decoder reads one: a part
    of no width is never visited, and a product with a side of no width is
    passed as its other side, so every node visited reads a bit or splits
    into two parts that both hold bits."""
    S = _simplicity()
    stack = [s]
    while stack:
        _charge()
        x = S.skip_of(stack.pop())
        if x is None:
            continue
        if x[0] == "+":
            if at >= len(bits):
                raise ValueError("the bits run out")
            b = bits[at]
            at += 1
            stack.append(x[2] if b else x[1])
        else:
            stack.append(x[2])
            stack.append(x[1])
    return at


_UNIT_TY = ("tuple", [])


def read_under(t, s, bits, at, memo=None):
    """Reads a value of declared type t from bits of the spend's type s, which
    narrows t: (value, next position). A part unit in the declaration is
    skipped and reads as None; a part unit in the spend only reads as ABSENT;
    a word that is not whole in the spend reads as ABSENT. Each written node's
    structure is computed once per reading (memo)."""
    if memo is None:
        memo = {}
    with _simplicity().reading():
        # The structure first, so the walks below find it and do not count a
        # level twice.
        structure(t, memo)
        return _read_under_level(t, s, bits, at, memo)


def _read_under_level(t, s, bits, at, memo):
    with _level_of(t):
        return _read_under(t, s, bits, at, memo)


def _read_under(t, s, bits, at, memo):
    S = _simplicity()
    if memo is None:
        memo = {}
    ts = structure(t, memo)
    if ts[0] == "1":
        return None, _skip(s, bits, at)
    if s[0] == "1":
        return dict(ABSENT), at
    k = t[0]
    if k in ("word", "Pubkey", "Signature"):
        if s is ts:
            w = S.bit_width(s)
            if at + w > len(bits):
                raise ValueError("the bits run out")
            v, _ = bits_value(t, bits[at:at + w])
            return v, at + w
        return dict(ABSENT), _skip(s, bits, at)
    if k in ("bool", "either", "option"):
        if s[0] != "+":
            raise ValueError("the spend's type does not have the shape of %s" % type_text(t))
        if at >= len(bits):
            raise ValueError("the bits run out")
        b = bits[at]
        at += 1
        unit = _UNIT_TY
        left, right = {"bool": (unit, unit), "either": (t[1], t[2]) if k == "either" else None,
                       "option": (unit, t[1]) if k == "option" else None}[k]
        v, at = _read_under_level(right if b else left, s[2] if b else s[1], bits, at, memo)
        if k == "bool":
            return b == 1, at
        if k == "option":
            return ({"some": v} if b else {"none": None}), at
        return ({"right": v} if b else {"left": v}), at
    if k == "array":
        _charge(t[2])
    items = t[1] if k == "tuple" else [t[1]] * t[2]
    vs, at = _read_fold(items, s, bits, at, memo)
    return vs, at


def _read_fold(items, s, bits, at, memo):
    _charge()
    if len(items) == 1:
        v, at = _read_under_level(items[0], s, bits, at, memo)
        return [v], at
    if s[0] == "1":
        out = []
        for it in items:
            v, at = _read_under_level(it, s, bits, at, memo)
            out.append(v)
        return out, at
    if s[0] != "*":
        raise ValueError("the spend's type does not have the shape of the declared tuple")
    h = _fold_split(len(items))
    a, at = _read_fold(items[:h], s[1], bits, at, memo)
    b, at = _read_fold(items[h:], s[2], bits, at, memo)
    return a + b, at


def _matches(v, branch):
    for c in branch:
        _charge()
        if _is_absent(v):
            raise ValueError(UNIT_PART)
        if c in ("false", "true") and v is (c == "true"):
            v = None
        elif isinstance(v, dict) and list(v) == [c]:
            v = v[c]
        else:
            return False
    return True


def follow_stack(d, params, slots, stack, outputs):
    """Follows a spend, in one reading. Returns {"output": i, "slots": {...}}
    or {"unknown": reason}: any refusal on the way, the allowance's among
    them, is the next state's being unknown, and says why."""
    with _simplicity().reading():
        try:
            return _follow_stack(d, params, slots, stack, outputs)
        except ValueError as e:
            return {"unknown": str(e)}


def _follow_stack(d, params, slots, stack, outputs):
    S = _simplicity()
    try:
        leaf, reading = _walk_stack(S, d, params, slots, stack)
    except ValueError as e:
        return {"unknown": "the walk failed: %s" % e}
    ps = [p for p in d["template"]["paths"] if p.get("leaf") == leaf]
    path = ps[0] if len(ps) == 1 else None
    if path is None:
        for p in ps:
            _charge()
            w = p["select"]["witness"]
            if w not in reading:
                return {"unknown": "the selecting witness %s was not reached" % w}
            try:
                hit = _matches(reading[w], p["select"]["branch"])
            except ValueError as e:
                if _is_budget_refusal(e):
                    raise
                return {"unknown": "the walk failed: %s" % e}
            if hit:
                path = p
                break
    if path is None:
        return {"unknown": "no path's select matches the spend"}
    if "continues" not in path:
        return {"unknown": "path %s declares no continues" % path["name"]}
    nxt = {}
    for slot, how in path["continues"]["slots"].items():
        _charge()
        if how == "same":
            nxt[slot] = slots[slot]
            continue
        w = how[len("witness:"):]
        if w not in reading:
            return {"unknown": "witness %s, which continues names, was not reached by the spend" % w}
        if _holds_absent(reading[w]):
            return {"unknown": "witness %s: %s" % (w, UNIT_PART)}
        if not isinstance(reading[w], str):
            return {"unknown": "witness %s's value is not a slot value" % w}
        nxt[slot] = reading[w]
    try:
        t = d["template"]
        spk = derive_tree(_model3(t, _node3(t["tree"], 0, "template.tree")), params, nxt)["script_pubkey"]
    except ValueError as e:
        return {"unknown": "the next state does not derive: %s" % e}
    hits = []
    for i, o in enumerate(outputs):
        _charge(max(min(len(o), len(spk)), 1))
        if o == spk:
            hits.append(i)
    if len(hits) == 1:
        return {"output": hits[0], "slots": nxt}
    if not hits:
        return {"unknown": "no output carries the derived script"}
    return {"unknown": "more than one output carries the derived script"}


# ---- The pool split covenant (templates/pool_split, pool_split_tap3) -------

POOL_SPLIT_MAX_ROWS = 63


def pool_split_table(rows):
    """The TABLE parameter of templates/pool_split: SHA256 over the rows in
    order, each the SHA256 of its scriptPubKey then its numerator as 4
    big-endian bytes. `rows` is [(script_pubkey bytes, numerator)]."""
    out = b""
    for script, num in rows:
        if not 0 <= num < 1 << 32:
            raise ValueError("a numerator is a 32-bit number")
        out += sha256(bytes(script)) + int(num).to_bytes(4, "big")
    return sha256(out)


def pool_split_payouts(numerators, denom, cap_bp, collected, withheld):
    """What a claim pays each row, row 0 first, as both templates rule it: of
    `collected`, at most cap_bp / 10,000 is withheld; each row from 1 gets
    floor(net * numerator / denom) of net = collected - withheld, and row 0 the
    rest. Raises ValueError for a claim the covenant refuses."""
    if not 0 < denom < 1 << 32 or not 0 <= cap_bp < 1 << 16:
        raise ValueError("denominator or cap out of range")
    if not 0 <= collected < 1 << 64 or not 0 <= withheld < 1 << 64:
        raise ValueError("amount out of range")
    if withheld * 10000 > collected * cap_bp:
        raise ValueError("withheld over the cap")
    if withheld > collected:
        raise ValueError("withheld over what is collected")
    net = collected - withheld
    shares = [net * n // denom for n in numerators[1:]]
    if sum(shares) > net:
        raise ValueError("the rows are owed more than the claim holds")
    return [net - sum(shares)] + shares


# ---- The Pignus vault, version 2 (templates/pignus_vault) -------------------

PIGNUS_MAX_PRECISION = 18


def _pignus_ranges(**values):
    for name, v in values.items():
        width = 8 if name == "precision" else 32 if name.endswith("_bp") or name.endswith("time") else 64
        if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v < 1 << width:
            raise ValueError("%s out of range" % name)


def pignus_vault_healthy(collateral, debt, price, precision, liq_bp):
    """Whether a vault is healthy at `price` (price / 10^precision debt atoms
    per collateral atom): collateral * price * 10,000 >= LIQ_BP * debt *
    10^precision, the comparison templates/pignus_vault makes at 192 bits."""
    _pignus_ranges(collateral=collateral, debt=debt, price=price, precision=precision, liq_bp=liq_bp)
    if precision > PIGNUS_MAX_PRECISION:
        raise ValueError("precision above 18")
    return collateral * price * 10000 >= liq_bp * debt * 10 ** precision


def pignus_vault_max_seizure(repaid, price, precision, bonus_bp):
    """The most collateral a liquidation that repays `repaid` may keep:
    the largest s with s * price * 10,000 <= repaid * BONUS_BP * 10^precision,
    saturated to 64 bits (no coin holds more)."""
    _pignus_ranges(repaid=repaid, price=price, precision=precision, bonus_bp=bonus_bp)
    if precision > PIGNUS_MAX_PRECISION:
        raise ValueError("precision above 18")
    if price == 0:
        raise ValueError("price out of range")
    return min(repaid * bonus_bp * 10 ** precision // (price * 10000), (1 << 64) - 1)


def pignus_vault_max_repay(collateral, debt, price, precision, target_bp, bonus_bp):
    """The most a liquidation before maturity may repay: the largest r <= debt
    such that repaying r - 1, at the most the liquidator may seize for it,
    leaves the vault below TARGET_BP, i.e. collateral * price * 10,000 +
    (r - 1) * TARGET_BP * u < TARGET_BP * debt * u + (r - 1) * BONUS_BP * u,
    u = 10^precision. 0 when no r is allowed."""
    _pignus_ranges(collateral=collateral, debt=debt, price=price, precision=precision,
                   target_bp=target_bp, bonus_bp=bonus_bp)
    if precision > PIGNUS_MAX_PRECISION:
        raise ValueError("precision above 18")
    u = 10 ** precision
    gap = target_bp * debt * u - collateral * price * 10000
    if debt == 0 or gap <= 0:
        return 0
    if target_bp <= bonus_bp:
        return debt
    step = u * (target_bp - bonus_bp)
    return min(debt, -(-gap // step))


def pignus_vault_liquidation(collateral, debt, last_time, time, price, precision, liq_bp, target_bp,
                             bonus_bp, paid, kept, matured):
    """A liquidation as templates/pignus_vault rules it, checked in the
    program's order. `paid` is what output 2k+1 pays the lender; `kept` is the
    successor's collateral when `paid` is below the debt, else what output 2k
    returns to the borrower. Returns the repaid debt, the seizure and the next
    state, or raises ValueError naming the first check that refuses."""
    _pignus_ranges(collateral=collateral, debt=debt, last_time=last_time, time=time, price=price,
                   precision=precision, liq_bp=liq_bp, target_bp=target_bp, bonus_bp=bonus_bp,
                   paid=paid, kept=kept)
    if time <= last_time:
        raise ValueError("attestation not newer than the vault's last")
    if precision > PIGNUS_MAX_PRECISION:
        raise ValueError("precision above 18")
    if paid == 0:
        raise ValueError("nothing paid to the lender")
    u = 10 ** precision
    full = paid >= debt
    r = debt if full else paid
    value = collateral * price * 10000
    if not matured:
        if value >= liq_bp * debt * u:
            raise ValueError("the vault is healthy at this price")
        if value + (r - 1) * target_bp * u >= target_bp * debt * u + (r - 1) * bonus_bp * u:
            raise ValueError("repays beyond the target")
    if kept > collateral:
        raise ValueError("keeps more than the collateral")
    seized = collateral - kept
    if seized * price * 10000 > r * bonus_bp * u:
        raise ValueError("seizes more than the price allows")
    if not full and (debt - r) * liq_bp * u > kept * price * 10000:
        raise ValueError("leaves the vault unhealthy")
    return {"repaid": r, "seized": seized, "closes": full,
            "debt_after": 0 if full else debt - r, "last_time_after": time}



# ---- The oracle bond (templates/oracle_bond) --------------------------------

ORACLE_PRICE_TAG = "Sequentia/oracle/price"
ORACLE_BOND_TAG = "Sequentia/oracle/bond"
ORACLE_BOND_NOTICE, ORACLE_BOND_WITHDRAW = 1, 2
ORACLE_BOND_BURN_SCRIPT = bytes([0x6A])
ORACLE_BOND_REASONS = ("length", "version", "key", "signature", "pair", "precision", "time", "price")


def bip340_verify(key, digest, sig):
    """BIP340: whether `sig` (64 bytes) is `key`'s (32-byte x-only) signature
    over the 32-byte `digest`."""
    key, digest, sig = bytes(key), bytes(digest), bytes(sig)
    if len(key) != 32 or len(digest) != 32 or len(sig) != 64:
        return False
    try:
        pt = _lift_x(int.from_bytes(key, "big"))
    except ValueError:
        return False
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if r >= P or s >= N:
        return False
    e = int.from_bytes(tagged("BIP0340/challenge", sig[:32] + key + digest), "big") % N
    R = _add(_mul(s, G), _mul(N - e, pt))
    return R is not None and R[1] % 2 == 0 and R[0] == r


def oracle_bond_conflict(bonded, m1, s1, m2, s2):
    """Whether two signed format-2 messages are a conflict the bond of the key
    `bonded` is slashed for: None when they are, else the first reason in
    ORACLE_BOND_REASONS that they are not. Beacons are not compared."""
    bonded, m1, m2 = bytes(bonded), bytes(m1), bytes(m2)
    if len(m1) != 142 or len(m2) != 142:
        return "length"
    if m1[0] != 2 or m2[0] != 2:
        return "version"
    if m1[1:33] != bonded or m2[1:33] != bonded:
        return "key"
    if not (bip340_verify(bonded, tagged(ORACLE_PRICE_TAG, m1), s1)
            and bip340_verify(bonded, tagged(ORACLE_PRICE_TAG, m2), s2)):
        return "signature"
    if m1[33:97] != m2[33:97]:
        return "pair"
    if m1[105] != m2[105]:
        return "precision"
    if m1[106:110] != m2[106:110]:
        return "time"
    if m1[97:105] == m2[97:105]:
        return "price"
    return None


def oracle_bond_burn_min(c):
    """The least a slash burns from a bond coin of `c` atoms: half, rounded up."""
    if not isinstance(c, int) or isinstance(c, bool) or not 0 <= c < 1 << 64:
        raise ValueError("amount out of range")
    return c - c // 2


def oracle_bond_digest(kind, genesis, txid, vout, dest=None):
    """The digest the oracle key signs to give notice on (kind 1) or to
    withdraw (kind 2, `dest` the SHA256 of the destination script) the coin
    `txid:vout`; `genesis` and `txid` in internal byte order."""
    if kind not in (ORACLE_BOND_NOTICE, ORACLE_BOND_WITHDRAW) or (dest is None) != (kind == ORACLE_BOND_NOTICE):
        raise ValueError("a notice names no destination and a withdrawal one")
    m = bytes([kind]) + unhex(genesis, 32) if isinstance(genesis, str) else bytes([kind]) + bytes(genesis)
    m += (unhex(txid, 32) if isinstance(txid, str) else bytes(txid)) + int(vout).to_bytes(4, "big")
    if dest is not None:
        m += unhex(dest, 32) if isinstance(dest, str) else bytes(dest)
    if len(m) != (69 if dest is None else 101):
        raise ValueError("genesis, txid and destination are 32 bytes each")
    return tagged(ORACLE_BOND_TAG, m)


# ---------------------------------------------------------------------------
# The capped sale (templates/capped_sale): the allocation tree
# ---------------------------------------------------------------------------

CAPPED_SALE_DEPTH = 16
CAPPED_SALE_MAX_BUYERS = 1 << CAPPED_SALE_DEPTH


def capped_sale_leaf(key, cap, bought):
    """A buyer's leaf: SHA256(0x00 || SHA256(key || cap || bought)), the cap
    and the amount bought as 8-byte big-endian atoms of the token."""
    key = bytes(key)
    if len(key) != 32:
        raise ValueError("a buyer's key is 32 bytes")
    for v in (cap, bought):
        if not 0 <= v < 1 << 64:
            raise ValueError("a cap or an amount bought is a 64-bit number")
    if bought > cap:
        raise ValueError("bought more than the cap")
    data = sha256(key + int(cap).to_bytes(8, "big") + int(bought).to_bytes(8, "big"))
    return sha256(b"\x00" + data)


def _capped_sale_node(left, right):
    return sha256(b"\x01" + left + right)


def _capped_sale_levels(entries):
    """Every level of the tree over `entries` [(key, cap, bought)], leaves
    first, as {position: hash} holding only positions under a used leaf;
    `empty[l]` is the hash of a subtree of level l with no buyer in it."""
    entries = list(entries)
    if len(entries) > CAPPED_SALE_MAX_BUYERS:
        raise ValueError("an allocation list holds at most %d buyers" % CAPPED_SALE_MAX_BUYERS)
    keys = [bytes(k) for k, _, _ in entries]
    if len(set(keys)) != len(keys):
        raise ValueError("a key is on the allocation list twice")
    empty = [capped_sale_leaf(bytes(32), 0, 0)]
    for _ in range(CAPPED_SALE_DEPTH):
        empty.append(_capped_sale_node(empty[-1], empty[-1]))
    level = {i: capped_sale_leaf(*e) for i, e in enumerate(entries)}
    levels = [level]
    for l in range(CAPPED_SALE_DEPTH):
        nxt = {}
        for p in {i >> 1 for i in level}:
            nxt[p] = _capped_sale_node(level.get(2 * p, empty[l]), level.get(2 * p + 1, empty[l]))
        level = nxt
        levels.append(level)
    return levels, empty


def capped_sale_root(entries):
    """The ALLOCATIONS slot: the root of the 16-level tree whose leaf i is
    entry i [(key, cap, bought)] of the list, every other leaf the zero key's
    with a zero cap. The sale starts with every `bought` at zero."""
    levels, empty = _capped_sale_levels(entries)
    return levels[-1].get(0, empty[-1])


def capped_sale_proof(entries, index):
    """The proof the purchase program folds for entry `index`: one
    (sibling, sibling_is_left) pair per level, leaf first."""
    levels, empty = _capped_sale_levels(entries)
    if not 0 <= index < len(levels[0]):
        raise ValueError("no buyer at that position")
    out, i = [], index
    for l in range(CAPPED_SALE_DEPTH):
        out.append((levels[l].get(i ^ 1, empty[l]), i & 1 == 1))
        i >>= 1
    return out


def capped_sale_payment(amount, num, den):
    """The least a purchase of `amount` pays the treasury: ceil(amount * num /
    den), which the program checks as paid * den >= amount * num."""
    for v in (amount, num, den):
        if not 0 <= v < 1 << 64:
            raise ValueError("an amount or a price part is a 64-bit number")
    if den == 0:
        raise ValueError("the price's denominator is zero")
    return -(-amount * num // den)
