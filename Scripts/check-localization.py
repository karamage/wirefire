#!/usr/bin/env python3
"""Lists user-visible strings that Resources/*.lproj lacks, and translations nothing uses any more.

The compiler reports the strings it sees. Titles that travel through `localized(_:)` are collected from the source.
"""
import glob
import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.chdir(ROOT)


def native_environment():
    """Swift as the Mac's own architecture, even if this Python is an Intel build running under Rosetta."""
    env = dict(os.environ)
    xcode = "/Applications/Xcode.app/Contents/Developer"
    if "DEVELOPER_DIR" not in env and os.path.isdir(xcode):
        env["DEVELOPER_DIR"] = xcode
    is_arm = subprocess.run(["sysctl", "-n", "hw.optional.arm64"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout.strip() == "1"
    return env, ["arch", "-arm64"] if is_arm else []


def compiled_keys():
    # A build directory of its own: the flags differ from normal builds, and incremental runs keep earlier results.
    out = os.path.join(ROOT, ".build/localization/strings")
    os.makedirs(out, exist_ok=True)
    flags = [x for f in ("-emit-localized-strings", "-emit-localized-strings-path", out) for x in ("-Xswiftc", f)]
    env, native = native_environment()
    build = subprocess.run(native + ["swift", "build", "--scratch-path", ".build/localization", "--product", "WirefireApp"] + flags,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    if build.returncode:
        sys.exit(build.stdout)
    keys = set()
    for source in glob.glob("Sources/WirefireApp/*.swift"):
        path = os.path.join(out, os.path.basename(source).replace(".swift", ".stringsdata"))
        if os.path.exists(path):
            for table in json.load(open(path))["tables"].values():
                keys.update(entry["key"] for entry in table)
    return keys


def dynamic_keys():
    read = lambda path: open(path).read()
    keys = set()
    findings = read("Sources/WireCore/Analysis/Findings.swift").split("/// A display filter")[0]
    keys.update(re.findall(r'case \.\w+: return "((?:[^"\\]|\\.)+)"', findings))
    fields = read("Sources/WireCore/Fields/FieldDef.swift")
    keys.update(re.findall(r'case \.\w+: return "([^"\\]+)"', fields.split("Format")[0]))
    menu = read("Sources/WirefireApp/MainMenu.swift")
    keys.update(re.findall(r'item\("([^"]+)"', menu))
    for group in re.findall(r'(?:let titles = |in )\[("[^\]]+)\]', menu):
        keys.update(re.findall(r'"([^"]+)"', group))
    states = re.search(r"enum ConnectionState.*?\n}", read("Sources/WireCore/Analysis/Flow.swift"), re.S).group(0)
    keys.update(k for k in re.findall(r'= "([^"]+)"', states))
    return keys


def main():
    needed = {k for k in compiled_keys() | dynamic_keys() if re.search(r"[A-Za-z]{2}", re.sub(r"%(\d+\$)?(@|lld|lf)", "", k))}
    failed = False
    for table in sorted(set(glob.glob("Resources/*.lproj/Localizable.strings")) - {"Resources/en.lproj/Localizable.strings"}):  # English text is the key
        data = json.loads(subprocess.check_output(["plutil", "-convert", "json", "-o", "-", table]))
        missing, unused = sorted(needed - set(data)), sorted(set(data) - needed)
        print(f"{table}: {len(needed) - len(missing)} of {len(needed)} translated")
        for key in missing:
            print("  missing:", json.dumps(key, ensure_ascii=False))
        for key in unused:
            print("  unused: ", json.dumps(key, ensure_ascii=False))
        for key, value in data.items():
            if sorted(re.findall(r"%(?:\d+\$)?(@|lld|lf)", key)) != sorted(re.findall(r"%(?:\d+\$)?(@|lld|lf)", value)):
                print("  wrong placeholders:", json.dumps(key, ensure_ascii=False))
                failed = True
        failed |= bool(missing)
    sys.exit(failed)


main()
