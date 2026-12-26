"""The package fixtures the origins serve, made fresh on every run under /fixtures/www.

- /simple/eggrd-matrix-pkg/          a PEP 503 simple index page for pip, linking
  /files/eggrd_matrix_pkg-1.0.0-py3-none-any.whl (a real wheel, its RECORD hashed);
- /npm/eggrd-matrix-pkg              an npm registry packument (JSON), its tarball at
  /npm/-/eggrd-matrix-pkg-1.0.0.tgz with the sha512 integrity and sha1 shasum npm checks;
- /goproxy/example.test/hello/@v/    a GOPROXY module (list, .info, .mod, .zip).

The page Chromium loads (`/`) and `/hello.txt` are the origin's own (origin/server.py).
"""
import base64
import hashlib
import io
import json
import os
import shutil
import tarfile
import zipfile

WWW = "/fixtures/www"
LISTED = "https://listed.example"
FIXED = (2026, 1, 1, 0, 0, 0)


def write(path, data):
    full = os.path.join(WWW, path.lstrip("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return full


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(zipfile.ZipInfo(name, FIXED), data)
    return buf.getvalue()


def wheel():
    name, version = "eggrd_matrix_pkg", "1.0.0"
    dist = f"{name}-{version}.dist-info"
    files = {
        f"{name}/__init__.py": 'WHO = "eggrd-matrix listed: installed by pip"\n',
        f"{dist}/METADATA": "Metadata-Version: 2.1\nName: eggrd-matrix-pkg\nVersion: 1.0.0\n",
        f"{dist}/WHEEL": "Wheel-Version: 1.0\nGenerator: eggrd-matrix\nRoot-Is-Purelib: true\n"
        "Tag: py3-none-any\n",
    }
    record = []
    for path, text in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest()).rstrip(b"=")
        record.append(f"{path},sha256={digest.decode()},{len(text.encode())}")
    record.append(f"{dist}/RECORD,,")
    files[f"{dist}/RECORD"] = "\n".join(record) + "\n"
    data = zip_bytes(list(files.items()))
    filename = f"{name}-{version}-py3-none-any.whl"
    write(f"/files/{filename}", data)
    sha = hashlib.sha256(data).hexdigest()
    link = f'<a href="/files/{filename}#sha256={sha}">{filename}</a>'
    write(
        "/simple/eggrd-matrix-pkg/index.html",
        f"<!DOCTYPE html><html><body>{link}</body></html>\n",
    )
    write(
        "/simple/index.html",
        '<!DOCTYPE html><html><body><a href="/simple/eggrd-matrix-pkg/">eggrd-matrix-pkg</a>'
        "</body></html>\n",
    )


def npm():
    name, version = "eggrd-matrix-pkg", "1.0.0"
    pkg = {"name": name, "version": version, "main": "index.js", "license": "MIT"}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for path, text in [
            ("package/package.json", json.dumps(pkg, indent=2) + "\n"),
            ("package/index.js", 'module.exports = "eggrd-matrix listed: installed by npm";\n'),
        ]:
            data = text.encode()
            info = tarfile.TarInfo(path)
            info.size, info.mode, info.mtime = len(data), 0o644, 1767225600
            t.addfile(info, io.BytesIO(data))
    tgz = buf.getvalue()
    write(f"/npm/-/{name}-{version}.tgz", tgz)
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(tgz).digest()).decode()
    packument = {
        "name": name,
        "dist-tags": {"latest": version},
        "versions": {
            version: dict(
                pkg,
                dist={
                    "tarball": f"{LISTED}/npm/-/{name}-{version}.tgz",
                    "integrity": integrity,
                    "shasum": hashlib.sha1(tgz).hexdigest(),
                },
            )
        },
    }
    write(f"/npm/{name}", json.dumps(packument, indent=2) + "\n")


def goproxy():
    mod, version = "example.test/hello", "v1.0.0"
    gomod = f"module {mod}\n\ngo 1.21\n"
    src = 'package hello\n\n// Who says where it came from.\nconst Who = "eggrd-matrix listed: downloaded by go"\n'
    base = f"/goproxy/{mod}/@v"
    write(f"{base}/list", f"{version}\n")
    write(f"{base}/{version}.info", json.dumps({"Version": version, "Time": "2026-01-01T00:00:00Z"}))
    write(f"{base}/{version}.mod", gomod)
    prefix = f"{mod}@{version}/"
    write(f"{base}/{version}.zip", zip_bytes([(prefix + "go.mod", gomod), (prefix + "hello.go", src)]))


def main():
    for d in ("files", "simple", "npm", "goproxy"):
        shutil.rmtree(os.path.join(WWW, d), ignore_errors=True)
    wheel()
    npm()
    goproxy()
    for root, dirs, files in os.walk(WWW):
        for d in dirs:
            os.chmod(os.path.join(root, d), 0o755)
        for f in files:
            os.chmod(os.path.join(root, f), 0o644)
    print("packages: /simple (pip), /npm (npm), /goproxy (go)")


main()
