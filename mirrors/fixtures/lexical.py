#!/usr/bin/env python3
"""Writes mirrors/fixtures/lexical.json: the lexical rule for a descriptor
file (docs/descriptor.md, The file's text), as cases every reader answers
alike. Each case is the file's bytes (hex, or a recipe for a large file) and
its verdict: the JSON value read, or the part every reader's refusal holds.
The verdicts are the rule; the values are what any JSON reader reads from a
text the rule accepts.

    python3 mirrors/fixtures/lexical.py          # writes the file
    python3 mirrors/fixtures/lexical.py --check  # fails when it differs
"""
import json
import os
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lexical.json")

NUMBER = "is not an integer in [0, 2^53)"
SURROGATE = "unpaired surrogate escape"
CONTROL = "raw control character"
ESCAPE = "invalid escape"
UTF8 = "the file is not UTF-8"
BOM = "byte order mark"
TWICE = "appears twice"
DEEP = "nests deeper than 300 levels"
AFTER = "the JSON has text after its value"
BAD = "the JSON is malformed"
SIZE = "more than the limit of 524288"

# (name, bytes, refusal or None when read)
CASES = [
    # Numbers.
    ("zero", b'{"n":0}', None),
    ("2^53 - 1", b'{"n":9007199254740991}', None),
    ("2^53", b'{"n":9007199254740992}', NUMBER),
    ("minus zero", b'{"n":-0}', NUMBER),
    ("minus zero at the top", b"-0", NUMBER),
    ("minus zero inside a string", b'{"s":"-0"}', None),
    ("a negative integer", b'{"n":-1}', NUMBER),
    ("a plus sign", b'{"n":+1}', NUMBER),
    ("a leading zero", b'{"n":01}', NUMBER),
    ("double zero", b'{"n":00}', NUMBER),
    ("a fraction", b'{"n":1.0}', NUMBER),
    ("an exponent", b'{"n":1e2}', NUMBER),
    ("a capital exponent", b'{"n":1E2}', NUMBER),
    ("a leading point", b'{"n":.5}', NUMBER),
    ("a 400-digit number", b'{"n":' + b"9" * 400 + b"}", NUMBER),
    ("a number at the top", b"7", None),
    # Literals.
    ("true, false and null", b'[true,false,null]', None),
    ("NaN", b'{"n":NaN}', BAD),
    ("Infinity", b'{"n":Infinity}', BAD),
    ("minus Infinity", b'{"n":-Infinity}', NUMBER),
    ("a literal misspelt", b'{"n":nul}', BAD),
    # Strings and escapes.
    ("every simple escape", b'{"s":"\\"\\\\\\/\\b\\f\\n\\r\\t"}', None),
    ("a \\u escape, either case", b'{"s":"\\u00e9\\u00E9"}', None),
    ("\\u0000", b'{"s":"\\u0000"}', None),
    ("a valid surrogate pair", b'{"s":"\\ud83d\\ude00"}', None),
    ("the lowest valid surrogate pair", b'{"s":"\\ud800\\udc00"}', None),
    ("the highest valid surrogate pair", b'{"s":"\\udbff\\udfff"}', None),
    ("an uppercase valid surrogate pair", b'{"s":"\\uD83D\\uDE00"}', None),
    ("an escaped backslash before ud800", b'{"s":"\\\\ud800"}', None),
    ("an escaped backslash before a lone high surrogate", b'{"s":"\\\\\\ud800"}', SURROGATE),
    ("a lone high surrogate", b'{"s":"\\ud800"}', SURROGATE),
    ("a lone high surrogate in uppercase hex", b'{"s":"\\uD800"}', SURROGATE),
    ("a lone high surrogate at the end of a string", b'{"s":"a\\udbff"}', SURROGATE),
    ("a high surrogate before a letter", b'{"s":"\\ud800x"}', SURROGATE),
    ("a high surrogate before an escaped quote", b'{"s":"\\ud800\\""}', SURROGATE),
    ("a high surrogate before an escaped backslash and udc00", b'{"s":"\\ud800\\\\udc00"}', SURROGATE),
    ("a high surrogate before a non-surrogate \\u escape", b'{"s":"\\ud800\\u0041"}', SURROGATE),
    ("a high surrogate before a second high", b'{"s":"\\ud800\\ud800"}', SURROGATE),
    ("a lone low surrogate", b'{"s":"\\udc00"}', SURROGATE),
    ("a lone low surrogate in uppercase hex", b'{"s":"\\uDFFF"}', SURROGATE),
    ("a reversed pair", b'{"s":"\\ude00\\ud83d"}', SURROGATE),
    ("a lone surrogate in a field name", b'{"\\udfff":1}', SURROGATE),
    ("a short \\u escape", b'{"s":"\\u12"}', ESCAPE),
    ("a \\u escape cut off at end of file", b'{"s":"\\u', ESCAPE),
    ("a trailing backslash at end of file", b'{"s":"\\', ESCAPE),
    ("an unknown escape", b'{"s":"\\x41"}', ESCAPE),
    ("a high surrogate escape, then \\u with a digit that is not hex", b'{"s":"\\ud83d\\ude0{"}', ESCAPE),
    ("a high surrogate before a truncated \\u escape", b'{"s":"\\ud800\\u"}', ESCAPE),
    ("a high surrogate before a \\u escape at end of file", b'{"s":"\\ud800\\u', ESCAPE),
    ("a raw control character", b'{"s":"a\x01b"}', CONTROL),
    ("a raw tab in a string", b'{"s":"a\tb"}', CONTROL),
    ("a raw line feed in a string", b'{"s":"a\nb"}', CONTROL),
    ("a raw delete in a string", b'{"s":"a\x7fb"}', None),
    ("a no-break space in a string", b'{"s":"a\xc2\xa0b"}', None),
    ("an unterminated string", b'{"s":"abc', BAD),
    # UTF-8.
    ("a four-byte character", b'{"s":"\xf0\x9f\x98\x80"}', None),
    ("an overlong slash", b'{"s":"\xc0\xaf"}', UTF8),
    ("an overlong zero", b'{"s":"\xe0\x80\x80"}', UTF8),
    ("a surrogate encoded in UTF-8", b'{"s":"\xed\xa0\x80"}', UTF8),
    ("a byte that is never UTF-8", b'{"s":"\xff"}', UTF8),
    ("a truncated character", b'{"s":"\xe2\x82"}', UTF8),
    ("a code point past U+10FFFF", b'{"s":"\xf4\x90\x80\x80"}', UTF8),
    ("a byte that is never UTF-8, between two tokens", b'{"s":\xff"a"}', UTF8),
    ("a byte that is never UTF-8, after the value", b'{"s":"a"}\xff', UTF8),
    ("a byte order mark", b'\xef\xbb\xbf{"n":1}', BOM),
    # Objects and arrays.
    ("an empty object", b"{}", None),
    ("an empty array", b"[]", None),
    ("a field named twice", b'{"a":1,"a":2}', TWICE),
    ("a field named twice deep", b'{"x":[{"y":{"a":1,"b":2,"a":3}}]}', TWICE),
    ("one name spelt two ways", b'{"ab":1,"a\\u0062":2}', TWICE),
    ("one name spelt as UTF-8 and as a surrogate pair", b'{"\xf0\x9f\x98\x80":1,"\\ud83d\\ude00":2}', TWICE),
    ("a field named __proto__", b'{"__proto__":1}', None),
    ("__proto__ named twice in two spellings", b'{"__proto__":1,"\\u005f_proto__":2}', TWICE),
    ("one name in two objects", b'[{"a":1},{"a":2}]', None),
    ("a trailing comma in an object", b'{"a":1,}', BAD),
    ("a trailing comma in an array", b'[1,]', BAD),
    ("a missing comma", b'[1 2]', BAD),
    ("a missing colon", b'{"a" 1}', BAD),
    ("a field name that is not a string", b'{a:1}', BAD),
    ("a line comment", b'{"a":1}//c', AFTER),
    ("a comment before the value", b'/*c*/{"a":1}', BAD),
    ("a comment inside", b'{"a":/*c*/1}', BAD),
    ("300 levels", b"[" * 300 + b"]" * 300, None),
    ("301 levels", b"[" * 301 + b"]" * 301, DEEP),
    ("an empty object at 300 levels", b"[" * 299 + b"{}" + b"]" * 299, None),
    ("an empty object at 301 levels", b"[" * 300 + b"{}" + b"]" * 300, DEEP),
    ("a top-level array", b"[1,2]", None),
    ("a top-level string", b'"s"', None),
    ("nothing", b"", BAD),
    ("only whitespace", b" \n", BAD),
    # Whitespace.
    ("space, tab, line feed and carriage return everywhere", b' \t\n\r{ \t\n\r"a" \t\n\r: \t\n\r[ 1 ,\t2\n]\r} \t\n\r', None),
    ("a form feed between tokens", b'{"a":\x0c1}', BAD),
    ("a vertical tab between tokens", b'{"a":\x0b1}', BAD),
    ("a no-break space between tokens", b'{"a":\xc2\xa01}', BAD),
    ("a line separator between tokens", b'{"a":\xe2\x80\xa81}', BAD),
    ("an ideographic space between tokens", b'{"a":\xe3\x80\x801}', BAD),
    ("a form feed after the value", b'{"a":1}\x0c', AFTER),
    ("a no-break space after the value", b'{"a":1}\xc2\xa0', AFTER),
    ("a NUL after the value", b'{"a":1}\x00', AFTER),
    ("a second value", b'{"a":1} {"b":2}', AFTER),
    ("a stray closing bracket", b'{"a":1}]', AFTER),
]

# Files at the size limit and one byte past it: the recipe's prefix, then the
# fill byte, then its suffix, to `total` bytes.
SIZED = [
    ("a file of 512 KiB", {"prefix": '{"s":"', "fill": "x", "suffix": '"}', "total": 524288}, None),
    ("a file of 512 KiB and one byte", {"prefix": '{"s":"', "fill": "x", "suffix": '"}', "total": 524289}, SIZE),
]


def build(recipe):
    p, f, s = (recipe[k].encode() for k in ("prefix", "fill", "suffix"))
    return p + f * (recipe["total"] - len(p) - len(s)) + s


def verdict(data, refused):
    if refused is not None:
        return {"refused": refused}
    return {"value": json.loads(data.decode("utf-8"))}


def cases():
    out = []
    for name, data, refused in CASES:
        out.append(dict({"name": name, "hex": data.hex()}, **verdict(data, refused)))
    for name, recipe, refused in SIZED:
        v = verdict(build(recipe), refused)
        if "value" in v:
            v = {"value_sha256": __import__("hashlib").sha256(json.dumps(v["value"], sort_keys=True,
                                                                         separators=(",", ":")).encode()).hexdigest()}
        out.append(dict({"name": name, "recipe": recipe}, **v))
    return out


def main():
    doc = {
        "about": "The lexical rule for a descriptor file, checked on its bytes before any JSON library reads "
                 "them (docs/descriptor.md, The file's text). Each case: the file's bytes as hex, or a recipe "
                 "(prefix, then fill repeated, then suffix, to total bytes); and either the JSON value every "
                 "reader reads (value; for a recipe, the SHA-256 of that value written as compact JSON with "
                 "sorted keys) or the part every reader's refusal holds (refused). Written by "
                 "mirrors/fixtures/lexical.py.",
        "cases": cases(),
    }
    text = json.dumps(doc, indent=1, ensure_ascii=True) + "\n"
    if "--check" in sys.argv:
        if open(OUT).read() != text:
            print("mirrors/fixtures/lexical.json differs from what lexical.py writes")
            return 1
        print("mirrors/fixtures/lexical.json is what lexical.py writes: %d cases" % len(doc["cases"]))
        return 0
    open(OUT, "w").write(text)
    print("wrote %d cases" % len(doc["cases"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
