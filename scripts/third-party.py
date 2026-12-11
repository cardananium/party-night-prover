#!/usr/bin/env python3
"""Generate THIRD_PARTY.md: the third-party software this repository depends on.

Rust: every third-party crate in the dependency closure of the public workspace
members, from `cargo metadata --format-version 1 --locked --offline` on
rust/Cargo.toml (name, version, licence expression, repository).

npm: every runtime dependency declared in packages/*/package.json (name,
version range, licence when node_modules holds the package, else "unknown").

Standard library only. Offline: it needs the crate sources in the local Cargo
registry cache and the two forks' checkouts in Cargo's git cache, and nothing else. The output is deterministic, so
`python3 scripts/third-party.py --check` tells whether the committed file is
current.

    python3 scripts/third-party.py            write THIRD_PARTY.md
    python3 scripts/third-party.py --check    exit 1 if the file is out of date
    python3 scripts/third-party.py --stdout   print instead of writing

A review report (licences outside the accepted set, crates that declare no
licence) goes to standard error.
"""

import argparse
import glob
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(REPO, "rust", "Cargo.toml")
# Cargo's source id of a git dependency on the project's own forks (blst, midnight-curves).
FORK_SOURCE = "git+https://github.com/cardananium/"
OUTPUT = os.path.join(REPO, "THIRD_PARTY.md")

# Workspace members whose dependencies do not count: read from an optional
# list beside the workspace (one crate name per line, '#' comments), so that a
# tree carrying crates that are not distributed produces the same report as
# one without them. An edge into an excluded crate from a counted one is
# reported (it should not exist) and not followed. Without the list, every
# member counts.
EXCLUDE_LIST = os.path.join(REPO, "export", "private-crates.txt")


def _excluded_members():
    try:
        with open(EXCLUDE_LIST, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return frozenset()
    return frozenset(l.split("#", 1)[0].strip() for l in lines if l.split("#", 1)[0].strip())


EXCLUDED_MEMBERS = _excluded_members()

# Licences accepted without a question. An expression is accepted when some
# choice among its `OR` alternatives uses only these.
ACCEPTED = frozenset(
    [
        "MIT",
        "Apache-2.0",
        "Apache-2.0 WITH LLVM-exception",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "Unicode-3.0",
        "Unicode-DFS-2016",
        "Zlib",
        "CDLA-Permissive-2.0",
        "OpenSSL",
        "MPL-2.0",
        "CC0-1.0",
        "Unlicense",
        "BSL-1.0",
        "0BSD",
    ]
)


# ---------------------------------------------------------------- SPDX ----


def normalise_expression(expr):
    """Collapse whitespace; the legacy `A/B` separator means `A OR B`."""
    expr = " ".join(expr.split())
    return re.sub(r"\s*/\s*", " OR ", expr)


def tokenise(expr):
    return re.findall(r"\(|\)|[^\s()]+", expr)


class Parser:
    """expr := term (OR term)* ; term := factor (AND factor)* ;
    factor := '(' expr ')' | ID [WITH ID]."""

    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        tok = self.peek()
        self.pos += 1
        return tok

    def parse(self):
        node = self.expr()
        if self.peek() is not None:
            raise ValueError("trailing tokens")
        return node

    def expr(self):
        nodes = [self.term()]
        while self.peek() == "OR":
            self.take()
            nodes.append(self.term())
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    def term(self):
        nodes = [self.factor()]
        while self.peek() == "AND":
            self.take()
            nodes.append(self.factor())
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def factor(self):
        tok = self.take()
        if tok is None:
            raise ValueError("unexpected end")
        if tok == "(":
            node = self.expr()
            if self.take() != ")":
                raise ValueError("missing )")
            return node
        if tok in (")", "AND", "OR", "WITH"):
            raise ValueError("unexpected " + tok)
        if self.peek() == "WITH":
            self.take()
            exc = self.take()
            if exc is None:
                raise ValueError("missing exception")
            return ("id", tok + " WITH " + exc)
        return ("id", tok)


def parse_expression(expr):
    return Parser(tokenise(expr)).parse()


def atoms(node):
    if node[0] == "id":
        yield node[1]
    else:
        for child in node[1]:
            for a in atoms(child):
                yield a


def satisfiable(node):
    """True when some choice among the OR alternatives is all accepted."""
    if node[0] == "id":
        return node[1] in ACCEPTED
    if node[0] == "or":
        return any(satisfiable(c) for c in node[1])
    return all(satisfiable(c) for c in node[1])


# --------------------------------------------------------------- cargo ----


def cargo_metadata():
    cmd = [
        os.environ.get("CARGO", "cargo"),
        "metadata",
        "--format-version",
        "1",
        "--locked",
        "--offline",
        "--manifest-path",
        MANIFEST,
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            cwd=REPO,
        )
    except OSError as err:
        sys.exit("third-party.py: cannot run cargo: %s" % err)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        sys.exit("third-party.py: cargo metadata failed (exit %d)" % proc.returncode)
    return json.loads(proc.stdout)


def closure(meta):
    """Return (packages by id, set of third-party ids, scope by id, edges).

    Scope is "runtime" (reached through normal dependencies), "build" (also
    reached through build dependencies) or "dev" (reached only through
    dev-dependencies of a workspace crate).
    """
    packages = {p["id"]: p for p in meta["packages"]}
    members = set(meta["workspace_members"])
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    public = sorted(i for i in members if packages[i]["name"] not in EXCLUDED_MEMBERS)
    excluded_edges = set()

    def walk(kinds):
        seen = set()
        stack = list(public)
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for dep in nodes[cur]["deps"]:
                target = dep["pkg"]
                if not any(k["kind"] in kinds for k in dep["dep_kinds"]):
                    continue
                if target in members and packages[target]["name"] in EXCLUDED_MEMBERS:
                    excluded_edges.add((packages[cur]["name"], packages[target]["name"]))
                    continue
                stack.append(target)
        return seen

    runtime = walk({None})
    build = walk({None, "build"})
    everything = walk({None, "build", "dev"})
    third = sorted(i for i in everything if i not in members)
    scope = {}
    for i in third:
        scope[i] = "runtime" if i in runtime else ("build" if i in build else "dev")
    return packages, third, scope, sorted(excluded_edges)


LICENSE_FILE_HINTS = [
    ("Apache-2.0 text", re.compile(r"Apache License\s+Version 2\.0", re.S)),
    ("MIT text", re.compile(r"Permission is hereby granted, free of charge")),
    ("BSD text", re.compile(r"Redistribution and use in source and binary forms")),
]


def license_cell(pkg):
    """The manifest's licence expression, or what to say when it has none."""
    declared = pkg.get("license")
    if declared:
        return normalise_expression(declared), False
    lf = pkg.get("license_file")
    if not lf:
        return "UNDECLARED", True
    text = ""
    try:
        path = os.path.join(os.path.dirname(pkg["manifest_path"]), lf)
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read(8192)
    except OSError:
        pass
    hint = ""
    for label, rx in LICENSE_FILE_HINTS:
        if rx.search(text):
            hint = ": " + label
            break
    return "UNDECLARED (license-file %s%s)" % (lf, hint), True


def version_key(version):
    return [int(p) if p.isdigit() else -1 for p in re.split(r"[.+-]", version)]


def rust_rows(meta):
    packages, third, scope, excluded_edges = closure(meta)
    rows = []
    review = {"undeclared": [], "outside": [], "unparsable": []}
    for i in third:
        pkg = packages[i]
        cell, undeclared = license_cell(pkg)
        # a modified fork is a crate fetched from the project's own repositories
        # (the [patch.crates-io] git entries), or still a path dependency
        source = pkg.get("source")
        fork = source is None or source.startswith(FORK_SOURCE)
        version = pkg["version"] + (" (modified fork, see NOTICE)" if fork else "")
        repo = pkg.get("repository") or "-"
        rows.append((pkg["name"], version_key(pkg["version"]), version, cell, repo, scope[i]))
        label = "%s %s (%s)" % (pkg["name"], pkg["version"], scope[i])
        if undeclared:
            review["undeclared"].append((label, cell))
            continue
        try:
            tree = parse_expression(cell)
        except ValueError:
            review["unparsable"].append((label, cell))
            continue
        outside = sorted(set(a for a in atoms(tree) if a not in ACCEPTED))
        if outside:
            review["outside"].append((label, cell, outside, satisfiable(tree)))
    rows.sort(key=lambda r: (r[0], r[1], r[2]))
    return rows, review, excluded_edges


# ----------------------------------------------------------------- npm ----


def read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def installed_license(name, package_dirs):
    for base in package_dirs + [REPO]:
        data = read_json(os.path.join(base, "node_modules", *name.split("/"), "package.json"))
        if not isinstance(data, dict):
            continue
        lic = data.get("license")
        if isinstance(lic, dict):
            lic = lic.get("type")
        if not lic and isinstance(data.get("licenses"), list):
            kinds = [x.get("type") for x in data["licenses"] if isinstance(x, dict) and x.get("type")]
            lic = " OR ".join(kinds) if kinds else None
        if isinstance(lic, str) and lic.strip():
            return normalise_expression(lic)
    return "unknown"


def npm_rows():
    manifests = sorted(glob.glob(os.path.join(REPO, "packages", "*", "package.json")))
    loaded = []
    for path in manifests:
        data = read_json(path)
        if isinstance(data, dict) and data.get("name"):
            loaded.append((os.path.dirname(path), data))
    own = set(d["name"] for _, d in loaded)
    dirs = [d for d, _ in loaded]
    rows = {}
    for _, data in loaded:
        for field in ("dependencies", "peerDependencies", "optionalDependencies"):
            for name, rng in sorted((data.get(field) or {}).items()):
                if name in own:
                    continue
                key = (name, rng, field)
                rows.setdefault(key, []).append(data["name"])
    out = []
    for (name, rng, field), users in sorted(rows.items()):
        out.append((name, rng, field, ", ".join(sorted(set(users))), installed_license(name, dirs)))
    return out


# -------------------------------------------------------------- output ----


def cell(text):
    return text.replace("|", "\\|")


def render(rust, npm):
    lines = []
    add = lines.append
    add("# Third-party software")
    add("")
    add("This file lists the third-party software that Party Night Prover depends on.")
    add("It is generated by `scripts/third-party.py` from `rust/Cargo.lock` and from")
    add("the `package.json` files under `packages/`. Do not edit it by hand;")
    add("regenerate it with `python3 scripts/third-party.py`.")
    add("")
    add("Code adapted from other projects, and the modified forks of two dependencies,")
    add("are described in `NOTICE`. The licence of this project is in `LICENSE`.")
    add("")
    add("## Rust crates")
    add("")
    add("The dependency closure of the workspace crates in this repository, from")
    add("`cargo metadata` on `rust/Cargo.toml`. Licence expressions are copied from each")
    add("crate's manifest (SPDX syntax; the legacy `/` separator is shown as `OR`). A")
    add("crate that offers a choice of licences (`OR`) may be used under any one of them.")
    add("The scope column is `runtime` for a normal dependency of a workspace crate,")
    add("`build` for one needed only by a build script, and `dev` for one needed only by")
    add("tests and examples.")
    add("")
    names = set(r[0] for r in rust)
    add("%d crate versions (%d distinct crates)." % (len(rust), len(names)))
    add("")
    add("| Crate | Version | Licence | Repository | Scope |")
    add("|---|---|---|---|---|")
    for name, _, version, lic, repo, scope in rust:
        add("| %s | %s | %s | %s | %s |" % (cell(name), cell(version), cell(lic), cell(repo), scope))
    add("")
    add("## npm packages")
    add("")
    add("The runtime dependencies declared in `packages/*/package.json`: `dependencies`,")
    add("`peerDependencies` and `optionalDependencies`, without the packages of this")
    add("repository, which are first-party. A peer dependency is supplied by the")
    add("application and is not bundled. The licence is read from `node_modules` when the")
    add("package is installed there, and is `unknown` otherwise.")
    add("")
    if npm:
        add("| Package | Version range | Declared as | Declared by | Licence |")
        add("|---|---|---|---|---|")
        for name, rng, field, users, lic in npm:
            add("| %s | `%s` | %s | %s | %s |" % (cell(name), cell(rng), field, cell(users), cell(lic)))
    else:
        add("None.")
    add("")
    add("## Test data derived from Midnight")
    add("")
    add("The tests prove transactions, preimages and keys made from Midnight's ledger code")
    add("and Midnight's published parameters, and replay exchanges recorded from Midnight's")
    add("proof server. None of these files is in this repository or in a package built from")
    add("it: the repository keeps only their SHA-256 pins")
    add("(`rust/crates/test/pnp-conformance/fixtures/*/manifest.txt`,")
    add("`rust/crates/test/pnp-ledger9-fixtures/fixtures/manifest.json`), and")
    add("`ci/fetch-fixtures.sh` generates the files into a cache outside the tree and checks")
    add("them against those pins. What it generates them from:")
    add("")
    add("| Source | Where it comes from | Used for |")
    add("|---|---|---|")
    add("| The `midnight-*` crates in the table above (Apache-2.0) | crates.io | the ledger 8 and ledger 9 transaction fixtures, the deployed circuits' preimages and the `count` contract's keys, built from fixed seeds by `pnp-conformance`'s `fixtures` example and `pnp-ledger9-fixtures`' `generate` example |")
    add("| The network's SRS and built-in circuit keys | `https://srs.midnight.network` and Midnight's S3 bucket, fetched by `ci/fetch-artefacts.sh` and `pnp-artefacts` (pinned in `rust/crates/tx/pnp-artefacts/manifests/`) | the inputs of key generation and of every deployed-circuit proof |")
    add("| `midnightntwrk/proof-server:8.1.0` and `:9.0.2` | Docker Hub | the recorded `/prove`, `/check`, `/k` and other exchanges the proof-server shim is held to (`pin-wire`) |")
    add("")
    add("Nothing of these is redistributed: a build or a test that needs them reads them")
    add("from the caches, and a published tree is checked to carry none of the pinned files.")
    add("")
    return "\n".join(lines)


def report(review, excluded_edges, stream):
    def out(text=""):
        stream.write(text + "\n")

    for a, b in excluded_edges:
        out("warning: public crate %s depends on %s, which is not public (edge not followed)" % (a, b))
    out("review: %d crates declare no licence" % len(review["undeclared"]))
    for label, cell_text in review["undeclared"]:
        out("  %s: %s" % (label, cell_text))
    out("review: %d licence expressions with a licence outside the accepted set" % len(review["outside"]))
    for label, expr, outside, ok in review["outside"]:
        out("  %s: %s  [outside: %s; %s]" % (
            label,
            expr,
            ", ".join(outside),
            "an accepted alternative exists" if ok else "NO accepted alternative",
        ))
    if review["unparsable"]:
        out("review: %d unparsable licence expressions" % len(review["unparsable"]))
        for label, expr in review["unparsable"]:
            out("  %s: %s" % (label, expr))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if THIRD_PARTY.md is out of date")
    ap.add_argument("--stdout", action="store_true", help="print the file instead of writing it")
    args = ap.parse_args()

    meta = cargo_metadata()
    rust, review, excluded_edges = rust_rows(meta)
    text = render(rust, npm_rows())
    if not text.endswith("\n"):
        text += "\n"

    report(review, excluded_edges, sys.stderr)
    if args.stdout:
        sys.stdout.write(text)
        return 0
    if args.check:
        try:
            with open(OUTPUT, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current != text:
            sys.stderr.write("THIRD_PARTY.md is out of date: run python3 scripts/third-party.py\n")
            return 1
        return 0
    with open(OUTPUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    sys.stderr.write("wrote THIRD_PARTY.md: %d crate versions\n" % len(rust))
    return 0


if __name__ == "__main__":
    sys.exit(main())
