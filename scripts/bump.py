"""file-only version bumper for Cargo.toml and Cargo.lock (defaults to minor bump)."""

import argparse
import pathlib
import re
import sys
import tomllib

SEMVER_RE = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)$")
CARGO_VER_RE = re.compile(r'(?m)^(\s*version\s*=\s*")([0-9]+\.[0-9]+\.[0-9]+)(")')
LOCK_NAME_RE = re.compile(r'(?m)^name\s*=\s*"([^"]+)"')
LOCK_SOURCE_RE = re.compile(r"(?m)^source\s*=")
LOCK_VER_RE = re.compile(r'(?m)^(version\s*=\s*")([0-9]+\.[0-9]+\.[0-9]+)(")')


def compute_next_version(current: str, level: str, explicit: str | None) -> str:
    """compute target X.Y.Z version from current version, level, or explicit override."""
    if explicit:
        clean = explicit.lstrip("v")
        if not SEMVER_RE.match(clean):
            raise ValueError(f"invalid version {explicit!r}; expected X.Y.Z")
        return clean
    m = SEMVER_RE.match(current)
    if not m:
        raise ValueError(f"cannot parse current version {current!r}")
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if level == "major":
        return f"{major + 1}.0.0"
    if level == "minor":
        return f"{major}.{minor + 1}.0"
    if level == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise ValueError(f"unknown level {level!r}; expected patch, minor, or major")


def local_cargo_package_names(root: pathlib.Path) -> set[str]:
    """collect package names from root Cargo.toml and any workspace member manifests."""
    names: set[str] = set()
    data = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    pkg = data.get("package")
    if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
        names.add(pkg["name"])
    ws = data.get("workspace")
    if isinstance(ws, dict):
        for pattern in ws.get("members", []):
            for member_dir in root.glob(str(pattern)):
                member_toml = member_dir / "Cargo.toml"
                if member_toml.is_file():
                    mdata = tomllib.loads(member_toml.read_text(encoding="utf-8"))
                    mpkg = mdata.get("package")
                    if isinstance(mpkg, dict) and isinstance(mpkg.get("name"), str):
                        names.add(mpkg["name"])
    return names


def patch_cargo_lock(lock_path: pathlib.Path, local_names: set[str], new_ver: str) -> None:
    """update version only in local [[package]] blocks (no source =) of Cargo.lock."""
    text = lock_path.read_text(encoding="utf-8")
    parts = re.split(r"(?m)(?=^\[\[package\]\]\s*$)", text)
    out: list[str] = []
    for block in parts:
        if block.startswith("[[package]]") and not LOCK_SOURCE_RE.search(block):
            nm = LOCK_NAME_RE.search(block)
            if nm and (not local_names or nm.group(1) in local_names):
                block = LOCK_VER_RE.sub(rf"\g<1>{new_ver}\g<3>", block, count=1)
        out.append(block)
    lock_path.write_text("".join(out), encoding="utf-8")


def bump_cargo(root: pathlib.Path, level: str, explicit: str | None) -> tuple[str, str]:
    """bump Cargo.toml package version and patch local Cargo.lock entries directly."""
    path = root / "Cargo.toml"
    text = path.read_text(encoding="utf-8")
    m = CARGO_VER_RE.search(text)
    if not m:
        raise ValueError('no version = "X.Y.Z" found in Cargo.toml')
    old_ver = m.group(2)
    new_ver = compute_next_version(old_ver, level, explicit)
    updated = CARGO_VER_RE.sub(rf"\g<1>{new_ver}\g<3>", text, count=1)
    path.write_text(updated, encoding="utf-8")
    lock_path = root / "Cargo.lock"
    if lock_path.is_file():
        patch_cargo_lock(lock_path, local_cargo_package_names(root), new_ver)
    return old_ver, new_ver


def main(argv: list[str] | None = None) -> int:
    """parse CLI args, bump manifest files, and print follow-up git commands."""
    parser = argparse.ArgumentParser(
        description="bump project version (file-only, no git mutations)."
    )
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path.cwd())
    parser.add_argument("--level", choices=("patch", "minor", "major"), default="minor")
    parser.add_argument("--version", default=None, help="explicit target version X.Y.Z")
    args = parser.parse_args(argv)

    old_ver, new_ver = bump_cargo(args.root.resolve(), args.level, args.version)
    print(f"bumped version: {old_ver} -> {new_ver}")
    print("next steps (after reviewing git diff and running make precommit):")
    print(
        f'  git commit -am "release v{new_ver}" && git tag v{new_ver} '
        f"&& git push && git push origin v{new_ver}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
