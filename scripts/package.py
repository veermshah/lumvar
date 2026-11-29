#!/usr/bin/env python3
"""Repackage the release binaries for npm and PyPI.

Takes the cargo-dist archives of one release (lumvar-cli-<target>.tar.xz / .zip)
and writes:

  <out>/npm/lumvar/                 the `lumvar` package: a small launcher with one
                                    optional dependency per platform
  <out>/npm/lumvar-<os>-<cpu>/      one package per platform with the binary
  <out>/pypi/lumvar-<v>-py3-none-<platform>.whl
                                    one wheel per platform; the binary is installed
                                    as the `lumvar` script

Usage: python3 scripts/package.py --version 0.3.0 --assets DIR --out DIR
Only the standard library is used.
"""
import argparse, base64, hashlib, io, json, os, pathlib, re, shutil, stat, sys, tarfile, zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOMEPAGE = "https://lumvar.veermickey.com"
REPO = "https://github.com/veermshah/veer-site"
DESCRIPTION = "Lumvar: a language for LLM agents whose compiler proves prompt-injection safety and KV-cache budgets before anything runs."
KEYWORDS = ["lumvar", "llm", "agents", "prompt-injection", "ai-security", "compiler", "mcp", "kv-cache", "programming-language"]

# Rust target -> (npm os, npm cpu, wheel platform tag or None to compute from glibc)
TARGETS = {
    "aarch64-apple-darwin": ("darwin", "arm64", "macosx_11_0_arm64"),
    "x86_64-apple-darwin": ("darwin", "x64", "macosx_10_12_x86_64"),
    "x86_64-unknown-linux-gnu": ("linux", "x64", None),
    "aarch64-unknown-linux-gnu": ("linux", "arm64", None),
    "x86_64-pc-windows-msvc": ("win32", "x64", "win_amd64"),
}


def extract_binary(archive: pathlib.Path, target: str) -> bytes:
    name = "lumvar.exe" if "windows" in target else "lumvar"
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as z:
            for n in z.namelist():
                if n.split("/")[-1] == name:
                    return z.read(n)
    else:
        with tarfile.open(archive) as t:
            for m in t.getmembers():
                if m.isfile() and m.name.split("/")[-1] == name:
                    return t.extractfile(m).read()
    raise SystemExit(f"{archive}: no `{name}` inside")


def glibc_tag(binary: bytes, arch: str) -> str:
    """manylinux tag from the newest GLIBC_2.N symbol version the binary needs."""
    versions = [int(v) for v in re.findall(rb"GLIBC_2\.(\d+)", binary)]
    minor = max(versions) if versions else 17
    return f"manylinux_2_{max(minor, 17)}_{arch}"


def write_npm(out: pathlib.Path, version: str, bins: dict):
    npm = out / "npm"
    shutil.rmtree(npm, ignore_errors=True)
    licenses = [ROOT / "LICENSE", ROOT / "LICENSE-EXCEPTION.md"]
    optional = {}
    for target, data in bins.items():
        os_, cpu, _ = TARGETS[target]
        name = f"lumvar-{os_}-{cpu}"
        d = npm / name
        (d / "bin").mkdir(parents=True)
        exe = "lumvar.exe" if os_ == "win32" else "lumvar"
        p = d / "bin" / exe
        p.write_bytes(data)
        p.chmod(0o755)
        for lic in licenses:
            shutil.copy(lic, d)
        meta = {
            "name": name,
            "version": version,
            "description": f"The lumvar binary for {os_}-{cpu}. Install `lumvar` instead.",
            "homepage": HOMEPAGE,
            "repository": {"type": "git", "url": f"git+{REPO}.git"},
            "license": "AGPL-3.0-or-later",
            "os": [os_],
            "cpu": [cpu],
            "files": ["bin/", "LICENSE", "LICENSE-EXCEPTION.md"],
            "preferUnplugged": True,
        }
        if os_ == "linux":
            meta["libc"] = ["glibc"]
        (d / "package.json").write_text(json.dumps(meta, indent=2) + "\n")
        (d / "README.md").write_text(f"# {name}\n\nThe prebuilt `lumvar` binary for {os_}-{cpu}. Install [`lumvar`](https://www.npmjs.com/package/lumvar) instead; it picks the right binary for your platform.\n")
        optional[name] = version
    main = npm / "lumvar"
    (main / "bin").mkdir(parents=True)
    shutil.copy(ROOT / "packaging" / "npm" / "bin" / "lumvar.js", main / "bin" / "lumvar.js")
    (main / "bin" / "lumvar.js").chmod(0o755)
    shutil.copy(ROOT / "packaging" / "npm" / "README.md", main / "README.md")
    for lic in licenses:
        shutil.copy(lic, main)
    meta = {
        "name": "lumvar",
        "version": version,
        "description": DESCRIPTION,
        "keywords": KEYWORDS,
        "homepage": HOMEPAGE,
        "repository": {"type": "git", "url": f"git+{REPO}.git"},
        "bugs": {"url": f"{REPO}/issues"},
        "license": "AGPL-3.0-or-later",
        "author": "Veer Shah",
        "bin": {"lumvar": "bin/lumvar.js"},
        "files": ["bin/", "README.md", "LICENSE", "LICENSE-EXCEPTION.md"],
        "engines": {"node": ">=18"},
        "optionalDependencies": dict(sorted(optional.items())),
    }
    (main / "package.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"npm: lumvar + {len(optional)} platform package(s) in {npm}")


def record_hash(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def write_wheel(out: pathlib.Path, version: str, target: str, binary: bytes):
    os_, cpu, tag = TARGETS[target]
    if tag is None:
        tag = glibc_tag(binary, "x86_64" if cpu == "x64" else "aarch64")
    exe = "lumvar.exe" if os_ == "win32" else "lumvar"
    dist = f"lumvar-{version}"
    files = []  # (archive path, bytes, executable)
    files.append(("lumvar/__init__.py", f'"""Lumvar: the `lumvar` command is installed as a native executable."""\n__version__ = "{version}"\n'.encode(), False))
    files.append(("lumvar/__main__.py", MAIN_PY.encode(), False))
    files.append((f"{dist}.data/scripts/{exe}", binary, True))
    readme = (ROOT / "packaging" / "python" / "README.md").read_text()
    metadata = "\n".join([
        "Metadata-Version: 2.4",
        "Name: lumvar",
        f"Version: {version}",
        f"Summary: {DESCRIPTION}",
        f"Home-page: {HOMEPAGE}",
        "Author: Veer Shah",
        "License-Expression: AGPL-3.0-or-later",
        "License-File: LICENSE",
        "License-File: LICENSE-EXCEPTION.md",
        f"Project-URL: Homepage, {HOMEPAGE}",
        f"Project-URL: Documentation, {HOMEPAGE}/agents/",
        f"Project-URL: Source, {REPO}",
        f"Keywords: {','.join(KEYWORDS)}",
        "Classifier: Development Status :: 3 - Alpha",
        "Classifier: Intended Audience :: Developers",
        "Classifier: Topic :: Software Development :: Compilers",
        "Classifier: Topic :: Security",
        "Classifier: Programming Language :: Rust",
        "Classifier: License :: OSI Approved :: GNU Affero General Public License v3 or later (AGPLv3+)",
        "Requires-Python: >=3.8",
        "Description-Content-Type: text/markdown",
        "",
        readme,
    ])
    di = f"{dist}.dist-info"
    files.append((f"{di}/METADATA", metadata.encode(), False))
    files.append((f"{di}/WHEEL", f"Wheel-Version: 1.0\nGenerator: lumvar-package\nRoot-Is-Purelib: false\nTag: py3-none-{tag}\n".encode(), False))
    files.append((f"{di}/licenses/LICENSE", (ROOT / "LICENSE").read_bytes(), False))
    files.append((f"{di}/licenses/LICENSE-EXCEPTION.md", (ROOT / "LICENSE-EXCEPTION.md").read_bytes(), False))
    record = "".join(f"{p},{record_hash(b)},{len(b)}\n" for p, b, _ in files) + f"{di}/RECORD,,\n"
    files.append((f"{di}/RECORD", record.encode(), False))
    path = out / "pypi" / f"lumvar-{version}-py3-none-{tag}.whl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data, exe_bit in files:
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = ((0o755 if exe_bit else 0o644) | stat.S_IFREG) << 16
            z.writestr(info, data)
    print(f"pypi: {path.name}")


MAIN_PY = '''"""`python -m lumvar ...` runs the installed lumvar executable."""
import os, subprocess, sys, sysconfig


def main():
    exe = "lumvar.exe" if os.name == "nt" else "lumvar"
    candidates = [os.path.join(sysconfig.get_path("scripts"), exe)]
    user = sysconfig.get_path("scripts", f"{os.name}_user") if os.name != "nt" else None
    if user:
        candidates.append(os.path.join(user, exe))
    for path in candidates:
        if os.path.isfile(path):
            if os.name == "nt":
                sys.exit(subprocess.call([path, *sys.argv[1:]]))
            os.execv(path, [path, *sys.argv[1:]])
    sys.exit("lumvar: executable not found; reinstall with `pip install --force-reinstall lumvar`")


if __name__ == "__main__":
    main()
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--assets", required=True, type=pathlib.Path)
    ap.add_argument("--out", required=True, type=pathlib.Path)
    a = ap.parse_args()
    version = a.version.lstrip("v")
    bins = {}
    for target in TARGETS:
        for ext in (".tar.xz", ".tar.gz", ".zip"):
            p = a.assets / f"lumvar-cli-{target}{ext}"
            if p.exists():
                bins[target] = extract_binary(p, target)
                break
        else:
            print(f"warning: no archive for {target}", file=sys.stderr)
    if not bins:
        sys.exit("no release archives found")
    write_npm(a.out, version, bins)
    shutil.rmtree(a.out / "pypi", ignore_errors=True)
    for target, data in bins.items():
        write_wheel(a.out, version, target, data)


if __name__ == "__main__":
    main()
