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
import hashlib
import json
import os
import struct

_HERE = os.path.dirname(os.path.abspath(__file__))
JETS_FILE = os.path.join(_HERE, "..", "fixtures", "elements-jets.json")

# ---------------------------------------------------------------------------
# A reading's budget: the guard that keeps a reader's work in proportion to
# its input. Every reading (a descriptor, a program, a spend) counts one step
# for each program node decoded, each type node made or visited by a walk,
# each value node read or skipped and each written type node parsed, and is
# refused once the count passes STEP_BUDGET. A depth gauge rides with it:
# each recursive call of a walk enters it, and a walk nested deeper than its
# stated limit (64 levels for a written type, 1,024 for a program's type) is
# refused from inside, whatever checks ran before it.

import contextvars  # noqa: E402

# At least four times the most steps the largest honest reading takes in
# this reader: 6,291,264, the walk of the program of the most nodes 256 KiB
# holds (docs/descriptor-vectors/hostile.json; the tests print it).
STEP_BUDGET = 26_000_000
WRITTEN_LEVELS = 64
PROGRAM_LEVELS = 1024
# Test-only: the names of stated limits switched off, to show the budget and
# the gauge hold without them ("leaves", "levels", "width", "depth", "nodes").
LIMITS_OFF = set()
MOST_STEPS = [0]

_current = contextvars.ContextVar("sequentia_reading", default=None)


class reading:
    """A reading's budget: the outermost `with reading():` makes one, any
    reading inside it uses the same one."""

    def __enter__(self):
        self.token = None
        if _current.get() is None:
            self.token = _current.set({"steps": 0, "written": 0, "program": 0})
        self.state = _current.get()
        return self

    @property
    def steps(self):
        return self.state["steps"]

    def __exit__(self, *_):
        if self.token is not None:
            MOST_STEPS[0] = max(MOST_STEPS[0], self.state["steps"])
            _current.reset(self.token)


def step(n=1):
    r = _current.get()
    if r is not None:
        r["steps"] += n
        if r["steps"] > STEP_BUDGET:
            raise DecodeError("the reading takes more than %d steps, over the limit of %d"
                              % (STEP_BUDGET, STEP_BUDGET))


class deeper:
    """One level of a recursive walk over a written type ("written") or a
    program's type ("program"), refused past its limit."""

    def __init__(self, kind):
        self.kind = kind

    def __enter__(self):
        r = _current.get()
        self.r = r
        if r is not None:
            r[self.kind] += 1
            limit = WRITTEN_LEVELS if self.kind == "written" else PROGRAM_LEVELS
            if r[self.kind] > limit:
                r[self.kind] -= 1
                raise DecodeError("the reading nests more than %d levels, over the limit of %d" % (limit, limit))

    def __exit__(self, *_):
        if self.r is not None:
            self.r[self.kind] -= 1


def limit_on(name):
    return name not in LIMITS_OFF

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
# Types: interned tuples ("1",), ("+", a, b), ("*", a, b).

_types = {}


# Everything computed per type is kept by the type's identity: types are
# interned, so id(t) names one type, and a lookup never hashes or compares a
# type's parts. A type's width, word size, depth and skip target are computed
# when it is interned, from its parts', so no walk over a type recurses.
_width = {}
_wlog = {}
_depth = {}
_skip = {}


def ty(kind, a=None, b=None):
    """The one object of a type: interned by its parts' identities, so that
    equal types are the same object and compare and hash in constant time."""
    key = (kind,) if kind == "1" else (kind, id(a), id(b))
    t = _types.get(key)
    if t is None:
        step()
        t = (kind,) if kind == "1" else (kind, a, b)
        _types[key] = t
        k = id(t)
        if kind == "1":
            _width[k], _wlog[k], _depth[k], _skip[k] = 0, None, 1, None
        else:
            ka, kb = id(a), id(b)
            wa, wb = _width[ka], _width[kb]
            _width[k] = min(1 + max(wa, wb), 0xffffffff) if kind == "+" else min(wa + wb, 0xffffffff)
            _depth[k] = 1 + max(_depth[ka], _depth[kb])
            if kind == "+":
                _wlog[k] = 0 if a[0] == "1" and b[0] == "1" else None
                _skip[k] = t
            else:
                _wlog[k] = _wlog[ka] + 1 if a is b and _wlog[ka] is not None else None
                # The library's typeSkip: a product with a side of no width
                # is read as its other side.
                _skip[k] = None if _width[k] == 0 else _skip[kb] if wa == 0 else _skip[ka] if wb == 0 else t
    return t


UNIT = ty("1")


def bit_width(t):
    """The number of bits a value of the type takes in the Bit Machine,
    capped as the library caps it, at 2^32 - 1."""
    return _width[id(t)]


def type_depth(t):
    """A type's depth: unit is 1, a sum or a product one more than its deeper part."""
    return _depth[id(t)]


_word_memo = {}


def word_type(bits):
    """The word of `bits` bits, a power of two."""
    t = _word_memo.get(bits)
    if t is None:
        t = ty("+", UNIT, UNIT)
        n = 1
        while n < bits:
            t, n = ty("*", t, t), 2 * n
        _word_memo[bits] = t
    return t


_text_memo = {}

# The widest word a reader recognises: 2^25 bits, the widest a written type
# can be. A wider word is written by its type root.
MAX_WORD_LOG = 25
# The widest a witness node's type may be: 65,536 leaves of 512 bits.
MAX_WITNESS_BITS = 1 << 25
# The deepest a type of a program's node may be.
MAX_TYPE_DEPTH = 1024


def word_log(t):
    """log2 of the word the type is, of any width, else None."""
    return _wlog[id(t)]


def word_bits(t):
    """N when the type is the N-bit word and N is at most 2^25, else None."""
    n = word_log(t)
    return 1 << n if n is not None and n <= MAX_WORD_LOG else None


def _post_order(t, done):
    """The parts of t not yet in `done`, children before parents, without
    recursion."""
    out, stack = [], [(t, False)]
    while stack:
        x, ready = stack.pop()
        if id(x) in done:
            continue
        if ready or x[0] == "1":
            done[id(x)] = None
            out.append(x)
            continue
        stack.append((x, True))
        stack.append((x[2], False))
        stack.append((x[1], False))
    return out


def structure_text(t):
    """A type written out: 1, wN for the N-bit word, (A+B), (A*B). Only for a
    type whose text is short: a written type's, or one structure_brief writes."""
    if id(t) not in _text_memo:
        for x in _post_order(t, {k: None for k in _text_memo}):
            step()
            if x is UNIT:
                v = "1"
            elif word_bits(x):
                v = "w%d" % word_bits(x)
            else:
                v = "(%s%s%s)" % (_text_memo[id(x[1])], x[0], _text_memo[id(x[2])])
            _text_memo[id(x)] = v
    return _text_memo[id(t)]


_text_len_memo = {}
BRIEF = 256
_LONG = 1 << 40


def _text_len(t):
    if id(t) not in _text_len_memo:
        for x in _post_order(t, {k: None for k in _text_len_memo}):
            step()
            if x is UNIT:
                n = 1
            elif word_log(x) is not None:
                n = 1 + len(str(word_bits(x))) if word_bits(x) else _LONG
            else:
                n = min(3 + _text_len_memo[id(x[1])] + _text_len_memo[id(x[2])], _LONG)
            _text_len_memo[id(x)] = n
    return _text_len_memo[id(t)]


def structure_brief(t):
    """A type for a message or a vector: its structure text when that is at
    most 256 characters and holds no word wider than 2^25 bits, else its
    root. A type is never expanded to find out."""
    if _text_len(t) <= BRIEF:
        return structure_text(t)
    return "the type of root %s" % type_root(t).hex()


_tmr_memo = {}


def type_root(t):
    """A type's Merkle root."""
    if id(t) not in _tmr_memo:
        for x in _post_order(t, {k: None for k in _tmr_memo}):
            step()
            _tmr_memo[id(x)] = _TYPE_IV["unit"] if x[0] == "1" else compress(
                _TYPE_IV["sum" if x[0] == "+" else "prod"], _tmr_memo[id(x[1])] + _tmr_memo[id(x[2])])
    return _tmr_memo[id(t)]


# ---------------------------------------------------------------------------
# The jets.

_JETS = None


def jets():
    global _JETS
    if _JETS is None:
        with open(JETS_FILE) as f:
            data = json.load(f)
        named = {}

        def resolve(name):
            if name not in named:
                d = data["types"][name]
                named[name] = UNIT if d[0] == "1" else ty(d[0], resolve(d[1]), resolve(d[2]))
            return named[name]
        trie = {}
        for j in data["jets"]:
            node = trie
            for c in j["code"][:-1]:
                node = node.setdefault(c, {})
            node[j["code"][-1]] = {"name": j["name"], "cmr": bytes.fromhex(j["cmr"]),
                                   "source": resolve(j["source"]), "target": resolve(j["target"]),
                                   "cost": j["cost"]}
        _JETS = trie
    return _JETS


# ---------------------------------------------------------------------------
# Bits.

class DecodeError(ValueError):
    pass


class Bits:
    """A stream of bits, most significant bit of each byte first."""

    def __init__(self, data):
        self.data = data
        self.pos = 0

    def bit(self):
        if self.pos >= 8 * len(self.data):
            raise DecodeError("the bits end early")
        b = (self.data[self.pos >> 3] >> (7 - (self.pos & 7))) & 1
        self.pos += 1
        return b

    def bits(self, n):
        v = 0
        for _ in range(n):
            v = (v << 1) | self.bit()
        return v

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
        left = 8 * len(self.data) - self.pos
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
        if node is None:
            raise DecodeError("an unknown jet")
        if "name" in node:
            return node
        node = node.get(bits.natural())


def _decode_node(bits, i):
    if bits.bit():
        if bits.bit():
            n = Node("jet")
            n.jet = _decode_jet(bits)
            return n
        depth = bits.natural()
        if depth > 32:
            raise DecodeError("a word is too wide")
        n = Node("word")
        size = 1 << (depth - 1)
        n.word = (size, bits.bits(size))
        return n
    code = bits.bits(2)
    if code == 3:
        if bits.bit():
            return Node("witness")
        n = Node("hidden")
        n.hidden = bytes(bits.bits(8) for _ in range(32))
        return n
    sub = bits.bits(2)
    if code == 2:
        if sub == 0:
            return Node("iden")
        if sub == 1:
            return Node("unit")
        if sub == 2:
            n = Node("fail")
            n.entropy = bytes(bits.bits(8) for _ in range(64))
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
    bits = Bits(program)
    count = bits.natural()
    step(count)
    nodes = [_decode_node(bits, i) for i in range(count)]
    bits.close()
    if nodes[-1].tag == "hidden":
        raise DecodeError("the root is hidden")
    for n in nodes:
        hidden = [nodes[c].tag == "hidden" for c in n.children]
        if any(hidden) and (n.tag != "case" or all(hidden)):
            raise DecodeError("a hidden node outside a case, or both of a case's children hidden")
    _canonical(nodes)
    if not spend:
        for n in nodes:
            if n.tag == "hidden" and n.hidden != fail_root():
                raise DecodeError(
                    "the program has a hidden node whose root %s is not a fail's; a program compiled "
                    "with debug symbols holds such nodes: seal one compiled without them" % n.hidden.hex())
    seen_hidden = set()
    for n in nodes:
        if n.tag == "hidden":
            if n.hidden in seen_hidden:
                raise DecodeError("the program's sharing is not maximal")
            seen_hidden.add(n.hidden)
    for n in nodes:
        n.cmr = _cmr(n, nodes)
    _infer(nodes)
    if limit_on("depth"):
        for n in nodes:
            if max(_depth[id(n.source)], _depth[id(n.target)]) > MAX_TYPE_DEPTH:
                raise DecodeError("a type of the program is more than %d levels deep, over the limit of %d"
                                  % (MAX_TYPE_DEPTH, MAX_TYPE_DEPTH))
    if limit_on("width"):
        for i, n in enumerate(witness_nodes(nodes)):
            if bit_width(n.target) > MAX_WITNESS_BITS:
                raise DecodeError("witness node %d is wider than %d bits, over the limit of %d"
                                  % (i, MAX_WITNESS_BITS, MAX_WITNESS_BITS))
    _sharing(nodes, False)
    return nodes


def read_witness(nodes, witness):
    """Reads each witness node's value from a spend's witness data, in the
    order the encoding lists the nodes, and checks the sharing with values."""
    with reading():
        wbits = Bits(witness)
        for n in nodes:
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
        x = _skip[id(stack.pop())]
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
    the root of the expression that writes the value, then its identity root
    with the word's type, then the jet root with its width as weight."""
    def bit_expr(b):
        return compress(_CMR_IV["injr" if b else "injl"], _ZERO + _CMR_IV["unit"])

    def expr(sz, v):
        if sz == 1:
            return bit_expr(v)
        half = sz // 2
        return compress(_CMR_IV["pair"], expr(half, v >> half) + expr(half, v & ((1 << half) - 1)))
    ih = compress(_IDENTITY_IV, _ZERO + expr(size, value))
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
    """A known type (a jet's, or a word's) as variables. Recursive over the
    type, whose depth the jet table and the word sizes fix (at most 13)."""
    v = memo.get(id(t))
    if v is None:
        step()
        with deeper("program"):
            v = _Var("1") if t[0] == "1" else _Var(t[0], (_var_of(t[1], memo), _var_of(t[2], memo)))
        memo[id(t)] = v
    return v


def _freeze(v, visiting):
    """The interned type of a variable, built children first without
    recursion. A variable met again while its parts are open is an infinite
    type."""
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
        for a in x.args:
            a = _find(a)
            if a.frozen is None:
                if id(a) in visiting:
                    raise DecodeError("the program's types are infinite")
                stack.append((a, False))
    return v.frozen


def _infer(nodes):
    memo = {}
    arrows = []
    step(len(nodes))
    for n in nodes:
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
            _unify(s, _var_of(n.jet["source"], memo))
            _unify(t, _var_of(n.jet["target"], memo))
        elif n.tag == "word":
            _unify(s, _Var("1"))
            _unify(t, _var_of(word_type(n.word[0]), memo))
        # witness, hidden and fail leave both free.
        arrows.append((s, t))
    root = arrows[-1]
    _unify(root[0], _Var("1"))
    _unify(root[1], _Var("1"))
    visiting = set()
    for n, (s, t) in zip(nodes, arrows):
        n.source = _freeze(s, visiting)
        n.target = _freeze(t, visiting)


# ---------------------------------------------------------------------------
# Sharing: no two nodes may be the same expression.

def _sharing(nodes, with_values):
    """Refuses two nodes that are one expression: the same combinator, jet or
    word, the same children and the same types. Without witness values, as a
    committed program is checked, a witness node and the nodes above it are
    never alike; with values, a witness node is alike another of the same value
    and type."""
    classes = {}  # an expression's key -> its class number
    ids = []      # each node's class number
    above_witness = []
    step(len(nodes))
    for n in nodes:
        aw = n.tag == "witness" or any(above_witness[c] for c in n.children)
        above_witness.append(aw)
        if n.tag == "hidden":
            key = ("hidden", n.hidden)
        else:
            payload = None
            if n.tag == "jet":
                payload = n.jet["cmr"]
            elif n.tag == "word":
                payload = n.word
            elif n.tag == "fail":
                payload = n.entropy
            elif n.tag == "witness":
                payload = tuple(n.value) if with_values else None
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
    step(len(nodes))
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
    step(len(nodes))
    for n in nodes:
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
    for i, n in enumerate(template):
        if n.tag == "witness":
            t_index[i] = len(t_index)
    reached = {}
    done = set()
    stack = [(len(template) - 1, len(pruned) - 1)]
    while stack:
        step()
        ti, pi = stack.pop()
        if (ti, pi) in done:
            continue
        done.add((ti, pi))
        t, p = template[ti], pruned[pi]
        if t.tag != p.tag:
            raise DecodeError("the pruned program differs from the template's at a position")
        if t.tag == "jet" and t.jet["cmr"] != p.jet["cmr"] or t.tag == "word" and t.word != p.word \
                or t.tag == "fail" and t.entropy != p.entropy:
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
