"""Less memory before anything runs. The extension links every transport and uses one, but Go prepares the tables of all
the packages when the process starts, and the compiled patterns of the transports alone held 1.6 MB of iOS's 50 to
the end. A pattern is compiled when it is first asked here.

usage: patch_start_ios.py <RawlineCore dir>   (after patch_memory_ios.py)
"""
import re
import sys
from pathlib import Path

METHODS = {
    "Match": ("b []byte", "bool"),
    "MatchString": ("s string", "bool"),
    "Find": ("b []byte", "[]byte"),
    "FindIndex": ("b []byte", "[]int"),
    "FindSubmatch": ("b []byte", "[][]byte"),
    "FindSubmatchIndex": ("b []byte", "[]int"),
    "FindString": ("s string", "string"),
    "FindStringIndex": ("s string", "[]int"),
    "FindStringSubmatch": ("s string", "[]string"),
    "FindStringSubmatchIndex": ("s string", "[]int"),
    "FindAll": ("b []byte, n int", "[][]byte"),
    "FindAllSubmatch": ("b []byte, n int", "[][][]byte"),
    "FindAllString": ("s string, n int", "[]string"),
    "FindAllStringIndex": ("s string, n int", "[][]int"),
    "FindAllStringSubmatch": ("s string, n int", "[][]string"),
    "FindAllStringSubmatchIndex": ("s string, n int", "[][]int"),
    "ReplaceAll": ("src, repl []byte", "[]byte"),
    "ReplaceAllFunc": ("src []byte, repl func([]byte) []byte", "[]byte"),
    "ReplaceAllString": ("src, repl string", "string"),
    "ReplaceAllLiteralString": ("src, repl string", "string"),
    "ReplaceAllStringFunc": ("src string, repl func(string) string", "string"),
    "Split": ("s string, n int", "[]string"),
    "SubexpIndex": ("name string", "int"),
    "SubexpNames": ("", "[]string"),
    "String": ("", "string"),
}

HEAD = """// Package lazyregexp is regexp.MustCompile that compiles at the first use (RawlineIOS, patch_start_ios.py).
package lazyregexp

import (
	"regexp"
	"sync"
)

type Regexp struct {
	text string
	once sync.Once
	re   *regexp.Regexp
}

func New(text string) *Regexp { return &Regexp{text: text} }

func (r *Regexp) get() *regexp.Regexp {
	r.once.Do(func() { r.re = regexp.MustCompile(r.text) })
	return r.re
}
"""

COMPILE = "regexp.MustCompile("
IMPORT = '"RawlineCore/internal/lazyregexp"'


def package(core: Path):
    text = HEAD
    for name, (parameters, result) in METHODS.items():
        names = [word.split()[0] for word in re.split(r", (?![^(]*\))", parameters) if word]
        text += f"\nfunc (r *Regexp) {name}({parameters}) {result} {{ return r.get().{name}({', '.join(names)}) }}\n"
    target = core / "internal/lazyregexp"
    target.mkdir(parents=True, exist_ok=True)
    (target / "lazyregexp.go").write_text(text, encoding="utf-8", newline="\n")


def declared(text: str) -> list[str]:
    """The variables of the package itself that are patterns and nothing else."""
    names, block = [], False
    for line in text.split("\n"):
        if line == "var (":
            block = True
        elif line == ")":
            block = False
        found = re.match(r"var (\w+) += regexp\.MustCompile\(", line) or block and re.match(r"\t(\w+) += regexp\.MustCompile\(", line)
        if found:
            names.append(found[1])
    return names


def lazy(directory: Path) -> int:
    paths = [p for p in sorted(directory.glob("*.go")) if not p.name.endswith("_test.go")]
    texts = {p: p.read_text(encoding="utf-8") for p in paths}
    code = "\n".join(re.sub(r"(?m)^\s*//.*$|\s// .*$", "", t) for t in texts.values())
    done = 0
    for path, text in texts.items():
        before = text
        for name in declared(text):
            # Only what is asked by a method we have: the rest may be handed on as a *regexp.Regexp. An exported one
            # may be used by another package.
            uses = re.findall(r"(?<![\w.])%s\b(?!\s+= regexp\.MustCompile\()(?:\.(\w+)\()?" % name, code)
            if name[0].isupper() or not all(use in METHODS for use in uses):
                continue
            text, count = re.subn(r"(?m)^((?:var |\t)%s +)= regexp\.MustCompile\(" % name, r"\1= lazyregexp.New(", text)
            done += count
        if text == before:
            continue
        rest = re.sub(r"(?m)^\s*//.*$", "", text).replace('"regexp"', "").replace(IMPORT, "")
        used = re.search(r"(?<![\w.])regexp\.", rest)
        old, new = '\t"regexp"\n', "\t" + IMPORT + "\n" + ('\t"regexp"\n' if used else "")
        if text.count(old) == 1:
            text = text.replace(old, new)
        elif text.count('import "regexp"\n') == 1:
            text = text.replace('import "regexp"\n', "import (\n" + new + ")\n")
        else:
            raise ValueError(f"Pinned source changed; review the imports of {path}")
        path.write_text(text, encoding="utf-8", newline="\n")
    return done


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve()
    package(root)
    # The roots Go falls back to when the system has none: iOS always has, and Go passes over them there. They were read
    # at every start, 140 certificates.
    dns = root / "carriers/freeturn/internal/client/dnsdial/doh.go"
    text = dns.read_text(encoding="utf-8")
    roots = '\t_ "golang.org/x/crypto/x509roots/fallback"\n'
    if text.count(roots) != 1:
        raise ValueError(f"Pinned source changed; review {dns}")
    dns.write_text(text.replace(roots, ""), encoding="utf-8", newline="\n")
    total = 0
    for top in ("rlios", "carriers"):
        total += sum(lazy(d) for d in [root / top, *(p for p in (root / top).rglob("*") if p.is_dir())])
    print(f"{total} patterns are compiled when they are first used")
    if total < 80:
        raise SystemExit("too few: review declared()")
