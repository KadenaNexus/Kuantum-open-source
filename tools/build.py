#!/usr/bin/env python3
"""Build kuantum-recovery.html: one self-contained file from src/.

    python3 tools/build.py                       # writes kuantum-recovery.html and SHA256SUMS
    python3 tools/build.py out.html '{"chain":"0"}'   # a test build with settings changed (tests only)

The bundle is plain concatenation, so it can be checked by eye against src/: kqv.js is wrapped as an object
named kqv, the import/export keywords are removed, and the BIP39 word list is embedded as text
(kqv.loadWordlist checks its SHA-256 before use).
"""
import hashlib, json, os, re, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
VERSION = "1.0.2"


def read(name):
    with open(os.path.join(ROOT, "src", name), encoding="utf-8") as f:
        return f.read()


def strip_exports(source):
    return re.sub(r"^export (?=(async )?(function|const|class|let) )", "", source, flags=re.M)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "kuantum-recovery.html")
    overrides = json.loads(sys.argv[2]) if len(sys.argv) > 2 else None

    kqv = read("kqv.js")
    names = re.findall(r"^export (?:async )?(?:function|const|class|let) (\w+)", kqv, re.M)
    kqv_block = "const kqv = (() => {\n" + strip_exports(kqv) + "\nreturn { " + ", ".join(names) + " };\n})();\n"

    recovery = read("recovery.js")
    recovery = re.sub(r'^import \* as kqv from "\./kqv\.js";\n', "", recovery, flags=re.M)
    if overrides:
        found = re.search(r"/\*CONFIG\*/(.*?)/\*END CONFIG\*/", recovery, re.S)
        config = json.loads(found.group(1))
        config.update(overrides)
        recovery = recovery[:found.start(1)] + json.dumps(config, indent=2) + recovery[found.end(1):]
    recovery = strip_exports(recovery)
    assert not re.search(r"^import ", recovery, re.M)

    words = read("bip39_english.txt")
    assert hashlib.sha256(words.encode()).hexdigest() == "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
    label = f"version {VERSION}" + (" (TEST BUILD – not for real use)" if overrides else "")

    bundle = ('"use strict";\n(() => {\n' + kqv_block + recovery +
              f"\nconst BIP39_ENGLISH = {json.dumps(words)};\nconst VERSION_TEXT = {json.dumps(label)};\n" +
              read("ui.js") + "\n})();")
    assert "</script" not in bundle.lower()
    # Real builds talk to HTTPS nodes only; test builds may also reach a local stand-in node.
    connect = "https: http://127.0.0.1:*" if overrides else "https:"
    html = read("template.html").replace("CONNECT_SRC", connect).replace("/*BUNDLE*/", bundle)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(html)
    digest = hashlib.sha256(html.encode()).hexdigest()
    if not overrides:
        with open(os.path.join(ROOT, "SHA256SUMS"), "w", newline="\n") as f:
            f.write(f"{digest}  kuantum-recovery.html\n")
    print(f"{out}\nSHA-256 {digest}")


if __name__ == "__main__":
    main()
