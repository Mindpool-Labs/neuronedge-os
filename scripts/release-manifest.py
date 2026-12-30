"""Build and check a flat, unsigned release directory. Requires Python 3.11+."""

import argparse
from contextlib import contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

SBOM = "neuronedge-os-sbom.cdx.json"
SUMS = "SHA256SUMS.txt"
MANIFEST = "release-manifest.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def invalid_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


def parse_json(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=invalid_constant)


@contextmanager
def bundle_directory(root):
    try:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as error:
        if error.errno in (errno.ENOTDIR, errno.ELOOP):
            raise ValueError("expected bundle directory") from error
        raise
    try:
        yield fd
    finally:
        os.close(fd)


def read_regular(root, name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError(f"symlink not allowed: {name}") from error
        raise
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "expected regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)


def render(root, names, version, commit_sha, target, verifying=False):
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?", version),
            "invalid release version")
    require(re.fullmatch(r"[0-9a-f]{40}", commit_sha), "invalid commit SHA")
    require(re.fullmatch(r"[A-Za-z0-9_-]+", target), "invalid target")
    require(names and len(set(names)) == len(names), "empty or duplicate artifact list")
    for name in names:
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name) and ".." not in name
                and name not in (SUMS, MANIFEST, SBOM), "invalid artifact name")

    payload = set(names) | {SBOM}
    expected = payload | ({SUMS, MANIFEST} if verifying else set())
    require(set(os.listdir(root)) == expected, "unexpected or missing file")
    artifacts = []
    checksums = []
    for name in sorted(payload):
        data = read_regular(root, name)
        digest = hashlib.sha256(data).hexdigest()
        checksums.append(f"{digest}  {name}\n")
        if name == SBOM:
            bom = parse_json(data)
            require(isinstance(bom, dict) and bom.get("bomFormat") == "CycloneDX"
                    and bom.get("specVersion") == "1.5" and isinstance(bom.get("components"), list),
                    "expected CycloneDX 1.5 JSON")
            sbom = dict(name=name, sha256=digest, bom_format="CycloneDX", spec_version="1.5")
        else:
            artifacts.append(dict(name=name, sha256=digest, size=len(data)))
    targets = {name: "x86_64-unknown-none" if name == "neuronedge-os-pvh" else target
               for name in names}
    manifest = dict(version=version, commit_sha=commit_sha, target=targets,
                    artifacts=artifacts, sbom=sbom)
    return {SUMS: "".join(checksums).encode(),
            MANIFEST: (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()}


def build(root, names, version, commit_sha, target):
    with bundle_directory(root) as directory:
        for name, data in render(directory, names, version, commit_sha, target).items():
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666, dir_fd=directory)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)


def verify(root):
    with bundle_directory(root) as directory:
        raw = read_regular(directory, MANIFEST)
        manifest = parse_json(raw)
        names = [item["name"] for item in manifest["artifacts"]]
        hosted = {manifest["target"][name] for name in names if name != "neuronedge-os-pvh"}
        require(len(hosted) <= 1, "inconsistent hosted targets")
        # Compare the same manifest bytes that supplied the inventory.
        expected = render(directory, names, manifest["version"], manifest["commit_sha"],
                          next(iter(hosted), "x86_64-unknown-none"), verifying=True)
        require(read_regular(directory, SUMS) == expected[SUMS], f"{SUMS} mismatch")
        require(raw == expected[MANIFEST], f"{MANIFEST} mismatch")


def self_test():
    def reject(operation, expected_substr):
        try:
            operation()
        except (OSError, ValueError) as error:
            if expected_substr not in str(error):
                raise AssertionError(f"expected {expected_substr!r}, got {error!r}") from error
            return
        raise AssertionError(f"accepted invalid bundle, expected {expected_substr!r}")

    with tempfile.TemporaryDirectory() as directory:
        parent = Path(directory)
        root = parent / "bundle"
        root.mkdir()
        binary = root / "worker"
        binary.write_bytes(b"abc")
        (root / "cli").write_bytes(b"cli")
        bom = root / SBOM
        valid = b'{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}'
        bom.write_bytes(valid)
        args = ("v1.2.3-rc.1", "a" * 40, "x86_64-unknown-linux-gnu")
        names = ["worker", "cli"]
        reject(lambda: build(root, [], *args), "empty or duplicate artifact list")
        reject(lambda: build(root, names + ["cli"], *args), "empty or duplicate artifact list")
        reject(lambda: build(root, ["../evil"], *args), "invalid artifact name")
        for bad in (valid.replace(b"1.5", b"1.4"), valid.replace(b"[]", b"{}"),
                    valid.replace(b"CycloneDX", b"other")):
            bom.write_bytes(bad)
            reject(lambda: build(root, names, *args), "expected CycloneDX 1.5 JSON")
        bom.write_bytes(b"{")
        reject(lambda: build(root, names, *args), "Expecting property name")
        bom.write_bytes(valid)
        build(root, names, *args)
        verify(root)
        link = parent / "link"
        link.symlink_to(root, target_is_directory=True)
        reject(lambda: verify(link), "expected bundle directory")

        manifest = root / MANIFEST
        sums = root / SUMS
        raw = manifest.read_bytes()
        empty = parent / "empty"
        empty.mkdir()
        (empty / SBOM).write_bytes(valid)
        (empty / SUMS).write_text(f"{hashlib.sha256(valid).hexdigest()}  {SBOM}\n")
        document = json.loads(raw)
        document.update(artifacts=[], target={})
        (empty / MANIFEST).write_text(json.dumps(document, sort_keys=True, indent=2) + "\n")
        reject(lambda: verify(empty), "empty or duplicate artifact list")

        for path, data, error in (
            (binary, b"abd", f"{SUMS} mismatch"),
            (bom, valid + b" ", f"{SUMS} mismatch"),
            (bom, valid.replace(b"[]", b"[NaN]"), "invalid JSON constant NaN"),
            (sums, sums.read_bytes() * 2, f"{SUMS} mismatch"),
            (manifest, raw.replace(b'"cli"', b'"../evil"'), "invalid artifact name"),
            (manifest, raw.replace(b'"name": "worker"', b'"name": "cli"'),
             "empty or duplicate artifact list"),
            (manifest, raw.replace(b'"size": 3', b'"size": 4'), f"{MANIFEST} mismatch"),
            (manifest, b'{"version":null,' + raw[1:], "duplicate JSON key"),
            (manifest, raw.replace(b'"size": 3', b'"size": NaN'), "invalid JSON constant NaN"),
            (manifest, raw.replace(args[0].encode(), b"1.2"), "invalid release version"),
            (manifest, raw.replace(args[1].encode(), b"abc"), "invalid commit SHA"),
            (manifest, raw.replace(args[2].encode(), b"bad/target"), "invalid target"),
            (manifest, raw.replace(args[2].encode(), b"aarch64", 1), "inconsistent hosted targets"),
        ):
            original = path.read_bytes()
            path.write_bytes(data)
            reject(lambda: verify(root), error)
            path.write_bytes(original)
        extra = root / "extra"
        extra.touch()
        reject(lambda: verify(root), "unexpected or missing file")
        extra.unlink()
        extra.mkdir()
        reject(lambda: verify(root), "unexpected or missing file")
        extra.rmdir()
        binary.unlink()
        reject(lambda: verify(root), "unexpected or missing file")
        outside = parent / "outside"
        outside.write_bytes(b"abc")
        binary.symlink_to(outside)
        reject(lambda: verify(root), "symlink not allowed")
        binary.unlink()
        os.mkfifo(binary)
        reject(lambda: verify(root), "expected regular file")
    print("release-manifest self-test passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    commands = parser.add_subparsers(dest="command")
    create = commands.add_parser("build")
    create.add_argument("--version", required=True)
    create.add_argument("--commit-sha", required=True)
    create.add_argument("--target", required=True)
    create.add_argument("directory", type=Path)
    create.add_argument("artifacts", nargs="+")
    commands.add_parser("verify").add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.self_test and not args.command:
        self_test()
    elif args.self_test or not args.command:
        parser.error("select build, verify or --self-test")
    elif args.command == "build":
        build(args.directory, args.artifacts, args.version, args.commit_sha, args.target)
    else:
        verify(args.directory)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit(f"release-manifest: {error}") from error
