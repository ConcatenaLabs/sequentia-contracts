"""Simplicity programs, read with no Simplicity library.

What a descriptor reader needs of a program (docs/descriptor.md, version 3):
decoding a program from its bits, with or without witness data; its
commitment root; the type of every node, by inference; its static cost bound;
and the values of its witness nodes. Written from the node's C library
(libsimplicity, in the node's src/simplicity): its decoder, type inference,
commitment roots and bound analysis. The jets are read from
mirrors/fixtures/elements-jets.json, which parity/jet_table.py extracts from the
same library. Only the Python standard library is used.
"""
import contextvars
import hashlib
import json
import os
import struct

_HERE = os.path.dirname(os.path.abspath(__file__))
JETS_FILE = os.path.join(_HERE, "..", "fixtures", "elements-jets.json")

# ---------------------------------------------------------------------------
# The stated limits (docs/descriptor.md, Limits): the same in every reader.

MAX_PROGRAM_BYTES = 32 * 1024
MAX_NODE_DEPTH = 1024
MAX_TYPE_DEPTH = 512
MAX_WITNESS_BITS = 1 << 21

# ---------------------------------------------------------------------------
# A reading's allowance. Every call that reads input (a descriptor parsed, a
# program read, a spend walked or followed) is one reading with one
# allowance. Every loop charges it by its trip count, in what the loop's work
# scales with: a node decoded, a bit read, a compression, a type made or
# visited, a value node read or skipped, a JSON element checked. A charge past
# the allowance is a refusal. The stated limits bound every input, and the
# allowance is at least twice the most any input within them takes in this
# reader (the tests print that most), so it never refuses one.
#
# A depth gauge rides with it: each recursive call of a walk over a written
# type or a program's type enters it, refused past 64 written or 512 program
# levels. Everything a reading caches (its type table, its jets' types, its
# texts and roots) lives in the reading and is freed at its end.

ALLOWANCE = 40_000_000
WRITTEN_LEVELS = 64
PROGRAM_LEVELS = MAX_TYPE_DEPTH
MOST = {"steps": 0, "written": 0, "program": 0}

_current = contextvars.ContextVar("sequentia_reading", default=None)


class _State:
    __slots__ = ("steps", "written", "program", "deepest_written", "deepest_program", "types", "jets")

    def __init__(self):
        self.steps = self.written = self.program = 0
        self.deepest_written = self.deepest_program = 0
        self.types = {}
        self.jets = {}


class reading:
    """A reading: the outermost `with reading():` makes the allowance and the
    reading's caches; any reading inside it uses the same."""

    def __enter__(self):
        self.token = None
        if _current.get() is None:
            self.token = _current.set(_State())
        self.state = _current.get()
        return self

    @property
    def steps(self):
        return self.state.steps

    def __exit__(self, *_):
        if self.token is not None:
            s = self.state
            MOST["steps"] = max(MOST["steps"], s.steps)
            MOST["written"] = max(MOST["written"], s.deepest_written)
            MOST["program"] = max(MOST["program"], s.deepest_program)
            _current.reset(self.token)


def step(n=1):
    """Charges n steps to the current reading (none outside one)."""
    r = _current.get()
    if r is not None:
        r.steps += n
        if r.steps > ALLOWANCE:
            raise DecodeError("the reading takes more than %d steps, over the limit of %d"
                              % (ALLOWANCE, ALLOWANCE))


class deeper:
    """One level of a recursive walk over a written type ("written") or a
    program's type ("program"), refused past its limit."""

    def __init__(self, kind):
        self.kind = kind

    def __enter__(self):
        r = _current.get()
        self.r = r
        if r is not None:
            limit = WRITTEN_LEVELS if self.kind == "written" else PROGRAM_LEVELS
            now = getattr(r, self.kind) + 1
            if now > limit:
                raise DecodeError("the reading nests more than %d levels, over the limit of %d" % (limit, limit))
            setattr(r, self.kind, now)
            if self.kind == "written":
                r.deepest_written = max(r.deepest_written, now)
            else:
                r.deepest_program = max(r.deepest_program, now)

    def __exit__(self, *_):
        if self.r is not None:
            setattr(self.r, self.kind, getattr(self.r, self.kind) - 1)


# ---------------------------------------------------------------------------
# SHA-256's compression function, which Simplicity's roots are built from.

_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]
_IV = (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
_M = 0xffffffff


def compress(state, block):
    """SHA-256's compression of one 64-byte block into a 32-byte state. Each
    node's commitment root costs one, so it is written for speed: rotations
    inline, the round's sums masked only where a later shift needs it."""
    h0, h1, h2, h3, h4, h5, h6, h7 = struct.unpack(">8I", state)
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        x = w[i - 15]; y = w[i - 2]
        w.append((w[i - 16] + w[i - 7]
                  + (((x >> 7) | (x << 25)) ^ ((x >> 18) | (x << 14)) ^ (x >> 3))
                  + (((y >> 17) | (y << 15)) ^ ((y >> 19) | (y << 13)) ^ (y >> 10))) & 0xffffffff)
    a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
    for k, wi in zip(_K, w):
        t1 = (h + ((((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7))) & 0xffffffff)
              + ((e & f) ^ (~e & g)) + k + wi)
        t2 = ((((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10))) & 0xffffffff) + ((a & b) ^ (a & c) ^ (b & c))
        h = g; g = f; f = e; e = (d + t1) & 0xffffffff
        d = c; c = b; b = a; a = (t1 + t2) & 0xffffffff
    return struct.pack(">8I", (h0 + a) & 0xffffffff, (h1 + b) & 0xffffffff, (h2 + c) & 0xffffffff,
                       (h3 + d) & 0xffffffff, (h4 + e) & 0xffffffff, (h5 + f) & 0xffffffff,
                       (h6 + g) & 0xffffffff, (h7 + h) & 0xffffffff)


def tag_iv(tag):
    """The initial state of a Simplicity tag: SHA-256's compression of the
    tag's hash written twice."""
    t = hashlib.sha256(tag.encode()).digest()
    return compress(struct.pack(">8I", *_IV), t + t)


_ZERO = bytes(32)
_CMR_IV = {name: tag_iv("Simplicity\x1fCommitment\x1f" + name) for name in (
    "iden", "unit", "injl", "injr", "take", "drop", "comp", "case", "pair", "disconnect",
    "witness", "fail")}
_IDENTITY_IV = tag_iv("Simplicity\x1fIdentity")
_JET_IV = tag_iv("Simplicity\x1fJet")
_TYPE_IV = {k: tag_iv("Simplicity\x1fType\x1f" + k) for k in ("unit", "sum", "prod")}

# ---------------------------------------------------------------------------
# Types: interned tuples (kind, a, b, width, depth, word_log, cache), kind
# "1", "+" or "*". A type carries its width, depth and word size, computed
# from its parts' when it is made, so no walk over a type recurses; cache is
# [skip target, root, text, text length], filled when first asked. Types are
# interned per reading (equal types are one object within it), and the table
# goes with the reading; a type kept after it still answers for itself.

_WIDTH_CAP = 0xffffffff
UNIT = ("1", None, None, 0, 1, None, [None, None, None, None])
_loose = {}  # the table outside any reading: for builders and tests


def _table():
    r = _current.get()
    return r.types if r is not None else _loose


def ty(kind, a=None, b=None):
    """The one object of a type within the reading: interned by its parts'
    identities, so that equal types are the same object."""
    if kind == "1":
        return UNIT
    table = _table()
    key = (kind, id(a), id(b))
    t = table.get(key)
    if t is None:
        step()
        wa, wb = a[3], b[3]
        if kind == "+":
            width = min(1 + max(wa, wb), _WIDTH_CAP)
            wlog = 0 if a[0] == "1" and b[0] == "1" else None
        else:
            width = min(wa + wb, _WIDTH_CAP)
            wlog = a[5] + 1 if a is b and a[5] is not None else None
        depth = 1 + max(a[4], b[4])
        if depth > MAX_TYPE_DEPTH:
            raise DecodeError("a type of the program is more than %d levels deep, over the limit of %d"
                              % (MAX_TYPE_DEPTH, MAX_TYPE_DEPTH))
        t = (kind, a, b, width, depth, wlog, [None, None, None, None])
        # The library's typeSkip: a product with a side of no width is read as
        # its other side; a sum is itself; a type of no width is nothing.
        if width == 0:
            t[6][0] = None
        elif kind == "*" and wa == 0:
            t[6][0] = b[6][0]
        elif kind == "*" and wb == 0:
            t[6][0] = a[6][0]
        else:
            t[6][0] = t
        table[key] = t
    return t


def bit_width(t):
    """The number of bits a value of the type takes in the Bit Machine,
    capped as the library caps it, at 2^32 - 1."""
    return t[3]


def type_depth(t):
    """A type's depth: unit is 1, a sum or a product one more than its deeper part."""
    return t[4]


def skip_of(t):
    """The part a value of the type is read as (typeSkip), or None."""
    return t[6][0]


def word_type(bits):
    """The word of `bits` bits, a power of two."""
    t = ty("+", UNIT, UNIT)
    n = 1
    while n < bits:
        t, n = ty("*", t, t), 2 * n
    return t


# The widest word a reader writes as wN: 2^21 bits, the widest a witness node
# may be. A wider word is written by its type root.
MAX_WORD_LOG = 21


def word_log(t):
    """log2 of the word the type is, of any width, else None."""
    return t[5]


def word_bits(t):
    """N when the type is the N-bit word and N is at most 2^21, else None."""
    n = word_log(t)
    return 1 << n if n is not None and n <= MAX_WORD_LOG else None


def _post_order(t, slot):
    """The parts of t whose cache `slot` is empty, children before parents,
    without recursion."""
    out, stack, seen = [], [(t, False)], set()
    while stack:
        step()
        x, ready = stack.pop()
        if x[6][slot] is not None or id(x) in seen:
            continue
        if ready or x[0] == "1":
            seen.add(id(x))
            out.append(x)
            continue
        stack.append((x, True))
        stack.append((x[2], False))
        stack.append((x[1], False))
    return out


def structure_text(t):
    """A type written out: 1, wN for the N-bit word, (A+B), (A*B). Only for a
    type whose text is short: a written type's, or one structure_brief writes."""
    for x in _post_order(t, 2):
        if x[0] == "1":
            v = "1"
        elif word_bits(x):
            v = "w%d" % word_bits(x)
        else:
            a, b = x[1][6][2], x[2][6][2]
            step(len(a) + len(b))
            v = "(%s%s%s)" % (a, x[0], b)
        x[6][2] = v
    return t[6][2]


BRIEF = 256
_LONG = 1 << 40


def _text_len(t):
    for x in _post_order(t, 3):
        if x[0] == "1":
            n = 1
        elif word_log(x) is not None:
            n = 1 + len(str(word_bits(x))) if word_bits(x) else _LONG
        else:
            n = min(3 + x[1][6][3] + x[2][6][3], _LONG)
        x[6][3] = n
    return t[6][3]


def structure_brief(t):
    """A type for a message or a vector: its structure text when that is at
    most 256 characters and holds no word wider than 2^21 bits, else its
    root. A type is never expanded to find out."""
    if _text_len(t) <= BRIEF:
        return structure_text(t)
    return "the type of root %s" % type_root(t).hex()


def type_root(t):
    """A type's Merkle root: one compression per part, each charged."""
    for x in _post_order(t, 1):
        x[6][1] = _TYPE_IV["unit"] if x[0] == "1" else compress(
            _TYPE_IV["sum" if x[0] == "+" else "prod"], x[1][6][1] + x[2][6][1])
    return t[6][1]


# ---------------------------------------------------------------------------
# The jets: their codes, roots and costs read once, their types as
# descriptions, made into types within each reading.

_JETS = None
_JET_TYPES = None


def jets():
    global _JETS, _JET_TYPES
    if _JETS is None:
        with open(JETS_FILE) as f:
            data = json.load(f)
        _JET_TYPES = data["types"]
        trie = {}
        for j in data["jets"]:
            node = trie
            for c in j["code"][:-1]:
                node = node.setdefault(c, {})
            node[j["code"][-1]] = {"name": j["name"], "cmr": bytes.fromhex(j["cmr"]),
                                   "source": j["source"], "target": j["target"], "cost": j["cost"]}
        _JETS = trie
    return _JETS


def jet_type(name):
    """A jet's type, by its name in the jet table, made within the reading
    without recursion (each part once)."""
    jets()
    r = _current.get()
    memo = r.jets if r is not None else {}
    if name in memo:
        return memo[name]
    stack = [(name, False)]
    while stack:
        step()
        x, ready = stack.pop()
        if x in memo:
            continue
        d = _JET_TYPES[x]
        if d[0] == "1":
            memo[x] = UNIT
        elif ready:
            memo[x] = ty(d[0], memo[d[1]], memo[d[2]])
        else:
            stack.append((x, True))
            stack.append((d[2], False))
            stack.append((d[1], False))
    return memo[name]


# ---------------------------------------------------------------------------
# Bits.

class DecodeError(ValueError):
    pass


class Bits:
    """A stream of bits, most significant bit of each byte first."""

    def __init__(self, data):
        self.data = data
        self.pos = 0

    def left(self):
        return 8 * len(self.data) - self.pos

    def bit(self):
        if self.pos >= 8 * len(self.data):
            raise DecodeError("the bits end early")
        b = (self.data[self.pos >> 3] >> (7 - (self.pos & 7))) & 1
        self.pos += 1
        return b

    def bits(self, n):
        """n bits as an integer, read from the bytes in one slice."""
        if n > self.left():
            raise DecodeError("the bits end early")
        if n == 0:
            return 0
        start, end = self.pos, self.pos + n
        first, last = start >> 3, (end - 1) >> 3
        v = int.from_bytes(self.data[first:last + 1], "big")
        v >>= 8 * (last + 1) - end
        self.pos = end
        return v & ((1 << n) - 1)

    def natural(self):
        """A positive integer, as the library's decodeUptoMaxInt reads it."""
        if self.bit() == 0:
            return 1
        n = self._upto65535()
        if n > 30:
            raise DecodeError("a number is out of range")
        return (1 << n) | self.bits(n)

    def _upto1bit(self):
        if self.bit() == 0:
            return 0, 0
        if self.bit() != 0:
            raise DecodeError("a number is out of range")
        return 1, self.bit()

    def _upto3(self):
        n, r = self._upto1bit()
        return r | (1 << n)

    def _upto3bits(self):
        if self.bit() == 0:
            return 0, 0
        n = self._upto3()
        return n, self.bits(n)

    def _upto15(self):
        n, r = self._upto3bits()
        return r | (1 << n)

    def _upto15bits(self):
        if self.bit() == 0:
            return 0, 0
        n = self._upto15()
        return n, self.bits(n)

    def _upto65535(self):
        n, r = self._upto15bits()
        return r | (1 << n)

    def close(self):
        """Refuses a stream with a byte left over, or with padding bits set."""
        left = self.left()
        if left >= 8:
            raise DecodeError("the bits have bytes left over")
        if left and self.bits(left) != 0:
            raise DecodeError("the bits end in padding that is not zero")


# ---------------------------------------------------------------------------
# Decoding.

class Node:
    __slots__ = ("tag", "children", "jet", "word", "hidden", "entropy", "value", "cmr",
                 "source", "target")

    def __init__(self, tag, children=()):
        self.tag = tag
        self.children = list(children)
        self.jet = self.word = self.hidden = self.entropy = self.value = None


def _decode_jet(bits):
    node = jets()
    for first in (bits.bit(),):
        node = node.get(first)
    while True:
        step()
        if node is None:
            raise DecodeError("an unknown jet")
        if "name" in node:
            return node
        node = node.get(bits.natural())


def _decode_node(bits, i, committed):
    if bits.bit():
        if bits.bit():
            n = Node("jet")
            n.jet = _decode_jet(bits)
            return n
        depth = bits.natural()
        if depth > 32:
            raise DecodeError("a word is too wide")
        size = 1 << (depth - 1)
        if size > bits.left():
            raise DecodeError("the bits end early")
        step(size)
        n = Node("word")
        n.word = (size, bits.bits(size))
        return n
    code = bits.bits(2)
    if code == 3:
        if bits.bit():
            return Node("witness")
        n = Node("hidden")
        n.hidden = bits.bits(256).to_bytes(32, "big")
        if committed and n.hidden != fail_root():
            raise DecodeError(
                "the program has a hidden node whose root %s is not a fail's; a program compiled "
                "with debug symbols holds such nodes: seal one compiled without them" % n.hidden.hex())
        return n
    sub = bits.bits(2)
    if code == 2:
        if sub == 0:
            return Node("iden")
        if sub == 1:
            return Node("unit")
        if sub == 2:
            n = Node("fail")
            n.entropy = bits.bits(512).to_bytes(64, "big")
            return n
        raise DecodeError("the program has a disconnect node")
    kids = []
    for _ in range(2 - code):
        k = bits.natural()
        if k > i:
            raise DecodeError("a node refers past the start")
        kids.append(i - k)
    tag = [["comp", "case", "pair", "disconnect"], ["injl", "injr", "take", "drop"]][code][sub]
    if tag == "disconnect":
        raise DecodeError("the program has a disconnect node")
    return Node(tag, kids)


def _canonical(nodes):
    """The nodes must be listed in the order a left-first post-order walk from
    the root visits them, each once."""
    order = []
    seen = set()
    stack = [(len(nodes) - 1, False)]
    while stack:
        step()
        i, expanded = stack.pop()
        if i in seen:
            continue
        if expanded or not nodes[i].children:
            seen.add(i)
            order.append(i)
            continue
        stack.append((i, True))
        for c in reversed(nodes[i].children):
            if c not in seen:
                stack.append((c, False))
    if order != list(range(len(nodes))):
        raise DecodeError("the program is not in canonical order")


def decode(program, witness=None, spend=None):
    """Decodes a program. Without witness data, as committed: witness nodes
    carry no value. With witness data (bytes), as a spend's pruned program,
    its values read after everything else is checked. Returns the nodes, root
    last, each with its root, source and target types, and, given witness
    data, each witness node's value as a list of bits. spend (default: whether
    witness data is given) reads the program by a spend's rules."""
    if spend is None:
        spend = witness is not None
    with reading():
        nodes = _decode_program(program, spend)
        if witness is not None:
            read_witness(nodes, witness)
        return nodes


def _decode_program(program, spend):
    """The checks in the order every reader makes them: the size; the
    encoding, node by node (a node past the start, a disconnect node, a
    committed hidden node other than a fail's root, a word longer than the
    bits left); the padding; hidden nodes beside a case's visible arm only;
    the node depth; the types (that they type, are finite, at most 512 levels
    deep, and each witness node at most 2^21 bits wide); then canonical order
    and sharing, and the roots."""
    if len(program) > MAX_PROGRAM_BYTES:
        raise DecodeError("the program is %d bytes, more than the limit of %d" % (len(program), MAX_PROGRAM_BYTES))
    bits = Bits(program)
    count = bits.natural()
    if count > bits.left() // 4 + 1:
        raise DecodeError("the bits end early")
    nodes = []
    for i in range(count):
        step()
        nodes.append(_decode_node(bits, i, not spend))
    bits.close()
    for n in nodes:
        step()
        hidden = [nodes[c].tag == "hidden" for c in n.children]
        if any(hidden) and (n.tag != "case" or all(hidden)):
            raise DecodeError("a hidden node outside a case, or both of a case's children hidden")
    if nodes[-1].tag == "hidden":
        raise DecodeError("the root is hidden")
    depth = []
    for n in nodes:
        step()
        d = 1 + max((depth[c] for c in n.children), default=0)
        if d > MAX_NODE_DEPTH:
            raise DecodeError("the program's nodes are more than %d deep, over the limit of %d"
                              % (MAX_NODE_DEPTH, MAX_NODE_DEPTH))
        depth.append(d)
    if not spend:
        _refers_once(nodes)
    _infer(nodes, check_widths=True)
    _canonical(nodes)
    seen_hidden = set()
    for n in nodes:
        step()
        if n.tag == "hidden":
            if n.hidden in seen_hidden:
                raise DecodeError("the program's sharing is not maximal")
            seen_hidden.add(n.hidden)
    for n in nodes:
        step()
        n.cmr = _cmr(n, nodes)
    _sharing(nodes, False)
    return nodes


def _refers_once(nodes):
    """A committed program refers once to a witness node and to every node
    above one: they have no sharing identity without witness data, so the
    library's maximal sharing counts each reference as its own node."""
    above, refs = [], [0] * len(nodes)
    for n in nodes:
        step()
        aw = n.tag == "witness"
        for c in n.children:
            aw = aw or above[c]
            refs[c] += 1
            if refs[c] > 1 and above[c]:
                raise DecodeError("the program's sharing is not maximal: it refers twice to a witness node or a "
                                  "node above one")
        above.append(aw)


def read_witness(nodes, witness):
    """Reads each witness node's value from a spend's witness data, in the
    order the encoding lists the nodes, and checks the sharing with values."""
    with reading():
        wbits = Bits(witness)
        for n in nodes:
            step()
            if n.tag == "witness":
                n.value = _read_value(n.target, wbits)
        wbits.close()
        _sharing(nodes, True)
        return nodes


def _read_value(t, bits):
    """A value's bits, as the library reads them: a part of no width is never
    visited, and a product with a side of no width is read as its other side
    (typeSkip), so every node visited reads a bit or splits into two parts
    that both hold bits."""
    out = []
    stack = [t]
    while stack:
        step()
        x = skip_of(stack.pop())
        if x is None:
            continue
        if x[0] == "+":
            b = bits.bit()
            out.append(b)
            stack.append(x[2] if b else x[1])
        else:
            stack.append(x[2])
            stack.append(x[1])
    return out


# ---------------------------------------------------------------------------
# Commitment roots.

def _word_cmr(size, value):
    """The root of a constant word, as the library's computeWordCMR builds it:
    the root of the expression that writes the value (a pair of halves, down
    to injl or injr of unit per bit), built level by level from the bits up,
    each pair one compression (charged), equal pairs once per level; then its
    identity root with the word's type, then the jet root with its width as
    weight."""
    leaf = {0: compress(_CMR_IV["injl"], _ZERO + _CMR_IV["unit"]),
            1: compress(_CMR_IV["injr"], _ZERO + _CMR_IV["unit"])}
    level = [leaf[(value >> (size - 1 - i)) & 1] for i in range(size)]
    step(size)
    while len(level) > 1:
        memo = {}
        nxt = []
        for i in range(0, len(level), 2):
            step()
            pair = level[i] + level[i + 1]
            h = memo.get(pair)
            if h is None:
                h = memo[pair] = compress(_CMR_IV["pair"], pair)
            nxt.append(h)
        level = nxt
    ih = compress(_IDENTITY_IV, _ZERO + level[0])
    ih = compress(ih, type_root(UNIT) + type_root(word_type(size)))
    return compress(_JET_IV, bytes(24) + struct.pack(">Q", size) + ih)


def _cmr(n, nodes):
    if n.tag == "jet":
        return n.jet["cmr"]
    if n.tag == "word":
        return _word_cmr(*n.word)
    if n.tag == "hidden":
        return n.hidden
    if n.tag == "fail":
        return compress(_CMR_IV["fail"], n.entropy)
    if n.tag in ("iden", "unit", "witness"):
        return _CMR_IV[n.tag]
    kids = [nodes[c].cmr for c in n.children]
    if len(kids) == 1:
        return compress(_CMR_IV[n.tag], _ZERO + kids[0])
    return compress(_CMR_IV[n.tag], kids[0] + kids[1])


# ---------------------------------------------------------------------------
# Type inference: unification of type variables.

class _Var:
    __slots__ = ("parent", "kind", "args", "frozen")

    def __init__(self, kind=None, args=()):
        self.parent = None
        self.kind = kind  # None for a free variable, else "1", "+" or "*"
        self.args = args
        self.frozen = None


def _find(v):
    while v.parent is not None:
        step()
        if v.parent.parent is not None:
            v.parent = v.parent.parent
        v = v.parent
    return v


def _unify(a, b):
    stack = [(a, b)]
    while stack:
        step()
        x, y = stack.pop()
        x, y = _find(x), _find(y)
        if x is y:
            continue
        if x.kind is None:
            x.parent = y
            continue
        if y.kind is None:
            y.parent = x
            continue
        if x.kind != y.kind:
            raise DecodeError("the program does not type")
        y.parent = x
        for p, q in zip(x.args, y.args):
            stack.append((p, q))


def _var_of(t, memo):
    """A known type (a jet's, or a word's) as variables, each part once,
    without recursion."""
    stack = [(t, False)]
    while stack:
        step()
        x, ready = stack.pop()
        if id(x) in memo:
            continue
        if x[0] == "1":
            memo[id(x)] = _Var("1")
        elif ready:
            memo[id(x)] = _Var(x[0], (memo[id(x[1])], memo[id(x[2])]))
        else:
            stack.append((x, True))
            stack.append((x[2], False))
            stack.append((x[1], False))
    return memo[id(t)]


def _freeze(v, visiting):
    """The interned type of a variable, built children first without
    recursion. A variable met again while its parts are open is an infinite
    type; a type deeper than 512 levels is refused as it is made."""
    v = _find(v)
    if v.frozen is not None:
        return v.frozen
    stack = [(v, False)]
    while stack:
        x, ready = stack.pop()
        x = _find(x)
        step()
        if x.frozen is not None:
            continue
        if x.kind is None or x.kind == "1":
            x.frozen = UNIT
            continue
        if ready:
            visiting.discard(id(x))
            x.frozen = ty(x.kind, _find(x.args[0]).frozen, _find(x.args[1]).frozen)
            continue
        if id(x) in visiting:
            raise DecodeError("the program's types are infinite")
        visiting.add(id(x))
        stack.append((x, True))
        for a in reversed(x.args):
            a = _find(a)
            if a.frozen is None:
                if id(a) in visiting:
                    raise DecodeError("the program's types are infinite")
                stack.append((a, False))
    return v.frozen


def _infer(nodes, check_widths=False):
    memo = {}
    arrows = []
    for n in nodes:
        step()
        k = [arrows[c] for c in n.children]
        s, t = _Var(), _Var()
        if n.tag == "iden":
            _unify(s, t)
        elif n.tag == "unit":
            _unify(t, _Var("1"))
        elif n.tag in ("injl", "injr"):
            other = _Var()
            _unify(k[0][0], s)
            _unify(t, _Var("+", (k[0][1], other) if n.tag == "injl" else (other, k[0][1])))
        elif n.tag in ("take", "drop"):
            other = _Var()
            _unify(s, _Var("*", (k[0][0], other) if n.tag == "take" else (other, k[0][0])))
            _unify(k[0][1], t)
        elif n.tag == "comp":
            _unify(k[0][0], s)
            _unify(k[1][1], t)
            _unify(k[0][1], k[1][0])
        elif n.tag == "pair":
            _unify(k[0][0], s)
            _unify(k[1][0], s)
            _unify(t, _Var("*", (k[0][1], k[1][1])))
        elif n.tag == "case":
            a, b, c = _Var(), _Var(), _Var()
            _unify(s, _Var("*", (_Var("+", (a, b)), c)))
            for side, x in ((0, a), (1, b)):
                if nodes[n.children[side]].tag != "hidden":
                    _unify(k[side][0], _Var("*", (x, c)))
                    _unify(k[side][1], t)
        elif n.tag == "jet":
            _unify(s, _var_of(jet_type(n.jet["source"]), memo))
            _unify(t, _var_of(jet_type(n.jet["target"]), memo))
        elif n.tag == "word":
            _unify(s, _Var("1"))
            _unify(t, _var_of(word_type(n.word[0]), memo))
        # witness, hidden and fail leave both free.
        arrows.append((s, t))
    root = arrows[-1]
    _unify(root[0], _Var("1"))
    _unify(root[1], _Var("1"))
    visiting = set()
    index = 0
    for n, (s, t) in zip(nodes, arrows):
        step()
        n.source = _freeze(s, visiting)
        n.target = _freeze(t, visiting)
        if check_widths and n.tag == "witness":
            if bit_width(n.target) > MAX_WITNESS_BITS:
                raise DecodeError("witness node %d is wider than %d bits, over the limit of %d"
                                  % (index, MAX_WITNESS_BITS, MAX_WITNESS_BITS))
            index += 1


# ---------------------------------------------------------------------------
# Sharing: no two nodes may be the same expression.

def _sharing(nodes, with_values):
    """Refuses two nodes that are one expression: the same combinator, jet or
    word (by its root), the same children and the same types. Without witness
    values, as a committed program is checked, a witness node and the nodes
    above it are never alike; with values, a witness node is alike another of
    the same value and type (each value charged by its bits)."""
    classes = {}  # an expression's key -> its class number
    ids = []      # each node's class number
    above_witness = []
    for n in nodes:
        step()
        aw = n.tag == "witness" or any(above_witness[c] for c in n.children)
        above_witness.append(aw)
        if n.tag == "hidden":
            key = ("hidden", n.hidden)
        else:
            payload = None
            if n.tag == "jet":
                payload = n.jet["cmr"]
            elif n.tag == "word":
                payload = n.cmr
            elif n.tag == "fail":
                payload = n.entropy
            elif n.tag == "witness" and with_values:
                step(len(n.value))
                payload = tuple(n.value)
            key = (n.tag, tuple(ids[c] for c in n.children), payload, id(n.source), id(n.target))
        if aw and not with_values:
            # Never alike another: a class of its own.
            ids.append(-1 - len(ids))
            continue
        if key in classes:
            raise DecodeError("the program's sharing is not maximal")
        classes[key] = len(classes)
        ids.append(classes[key])


# ---------------------------------------------------------------------------
# Cost: the library's bound analysis.

OVERHEAD = 100
_CAP = 0xffffffff


def fail_root():
    """The one hidden node a committed program may hold: the commitment root
    of a fail node of zero entropy, the arm the compiler's unwrap never takes."""
    return compress(_CMR_IV["fail"], bytes(64))


def cannot_succeed(nodes):
    """For each node of a committed program, whether it cannot succeed: a
    fail, or a hidden node (a fail's root); a case both of whose arms cannot;
    any other combinator with a child that cannot."""
    marks = []
    for n in nodes:
        step()
        k = [marks[c] for c in n.children]
        if n.tag in ("fail", "hidden"):
            m = True
        elif n.tag == "case":
            m = k[0] and k[1]
        else:
            m = any(k)
        marks.append(m)
    return marks


def cost_program(nodes):
    """The cost program: every case with exactly one arm that cannot succeed
    has that arm replaced by a hidden node of its root. It keeps the committed
    program's sharing, is listed in canonical order, and has its types
    inferred again. Raises DecodeError when the root cannot succeed."""
    marks = cannot_succeed(nodes)
    if marks[-1]:
        raise DecodeError("the program cannot succeed: its root cannot succeed, so it has no cost program")
    out, index = [], {}

    def hidden_of(root):
        key = ("hidden", root)
        if key not in index:
            h = Node("hidden")
            h.hidden = h.cmr = root
            out.append(h)
            index[key] = len(out) - 1
        return index[key]

    # Left-first post-order from the root, without recursion: a node is
    # emitted once its children are, and a case's arm that cannot succeed is
    # emitted as a hidden node in its place among them, so that the order is
    # canonical.
    hid = {}
    stack = [("node", len(nodes) - 1, False)]
    while stack:
        what, i, ready = stack.pop()
        step()
        if what == "hide":
            hid[i] = hidden_of(nodes[i].cmr)
            continue
        if i in index:
            continue
        n = nodes[i]
        if n.tag == "hidden":
            index[i] = hidden_of(n.hidden)
            continue
        if not ready:
            stack.append(("node", i, True))
            for c in reversed(n.children):
                if n.tag == "case" and marks[c]:
                    stack.append(("hide", c, False))
                elif c not in index:
                    stack.append(("node", c, False))
            continue
        kids = [hid[c] if n.tag == "case" and marks[c] else index[c] for c in n.children]
        m = Node(n.tag, kids)
        m.jet, m.word, m.hidden, m.entropy, m.cmr = n.jet, n.word, n.hidden, n.entropy, n.cmr
        out.append(m)
        index[i] = len(out) - 1
    _infer(out)
    return out


def cost_milli(nodes):
    """The static cost bound of a decoded program, in milli weight units, as
    the library's analyseBounds computes it. On a committed program holding a
    fail node, which the library never decodes, the fail costs nothing: that
    number is not max_cost_wu, which is the bound of cost_program(nodes)."""
    cost = []
    for n in nodes:
        step()
        k = [cost[c] for c in n.children]
        if n.tag in ("hidden", "fail"):
            c = 0
        elif n.tag == "iden":
            c = OVERHEAD + bit_width(n.source)
        elif n.tag in ("witness", "word"):
            c = OVERHEAD + bit_width(n.target)
        elif n.tag == "jet":
            c = OVERHEAD + n.jet["cost"]
        elif n.tag == "unit":
            c = OVERHEAD
        elif n.tag == "case":
            c = OVERHEAD + max(k)
        elif n.tag == "comp":
            c = OVERHEAD + bit_width(nodes[n.children[0]].target) + k[0] + k[1]
        elif n.tag == "pair":
            c = OVERHEAD + k[0] + k[1]
        else:  # injl, injr, take, drop
            c = OVERHEAD + k[0]
        cost.append(min(c, _CAP))
    return cost[-1]


def witness_nodes(nodes):
    """The witness nodes, in the order the encoding lists them."""
    return [n for n in nodes if n.tag == "witness"]


def root(nodes):
    return nodes[-1].cmr.hex()


# ---------------------------------------------------------------------------
# Walking a template's program and a spend's pruned program together.

def walk(template, pruned):
    """Pairs each template node with the pruned node at the same position,
    from the root. Returns {template witness index: pruned witness node}.
    Raises DecodeError when the pruned program differs at a position."""
    t_index = {}
    # The walk goes down only where the template has a witness node below: a
    # committed program refers once to each such node, so each has one
    # position and one node of the spend. Below no witness there is nothing
    # to read, and the equal roots already make the two alike.
    above = []
    for i, n in enumerate(template):
        step()
        if n.tag == "witness":
            t_index[i] = len(t_index)
        above.append(n.tag == "witness" or any(above[c] for c in n.children))
    reached = {}
    done = set()
    stack = [(len(template) - 1, len(pruned) - 1)]
    while stack:
        step()
        ti, pi = stack.pop()
        if not above[ti] or (ti, pi) in done:
            continue
        done.add((ti, pi))
        t, p = template[ti], pruned[pi]
        if t.tag != p.tag:
            raise DecodeError("the pruned program differs from the template's at a position")
        if t.tag in ("jet", "word", "fail") and t.cmr != p.cmr:
            raise DecodeError("the pruned program differs from the template's at a position")
        if t.tag == "witness":
            reached.setdefault(t_index[ti], []).append(p)
            continue
        for tc, pc in zip(t.children, p.children):
            if pruned[pc].tag == "hidden":
                if template[tc].cmr != pruned[pc].hidden:
                    raise DecodeError("the pruned program differs from the template's at a position")
                continue
            if template[tc].tag == "hidden":
                raise DecodeError("the pruned program differs from the template's at a position")
            stack.append((tc, pc))
    return reached
