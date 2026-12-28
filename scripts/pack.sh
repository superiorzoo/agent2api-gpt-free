#!/usr/bin/env bash
# 构建并把 pack.json / wasm.json / <entry>.wasm / assets/ 平铺打成标准插件 ZIP。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && (pwd -W 2>/dev/null || pwd))"
cd "$ROOT"

PY_BIN=""
for cand in python3 python py; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import zipfile, json" >/dev/null 2>&1; then
    if [ "$cand" = "py" ]; then
      PY_BIN="py -3"
    else
      PY_BIN="$cand"
    fi
    break
  fi
done
if [ -z "$PY_BIN" ]; then
  echo "未找到可用的 Python 3（python3/python/py），无法执行打包脚本" >&2
  exit 1
fi

mkdir -p "$ROOT/dist"
# shellcheck disable=SC2086
$PY_BIN - "$ROOT" <<'PY'
import hashlib
import json
import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import zipfile

cargo_exe = shutil.which("cargo") or ("cargo.exe" if os.name == "nt" else "cargo")

root = pathlib.Path(sys.argv[1])
pack = json.loads((root / "pack.json").read_text(encoding="utf-8"))


def path_variants(p: pathlib.Path):
    s = str(p)
    if s.startswith("\\\\?\\"):
        s = s[4:]
    out = []
    for cand in (s, s.replace("\\", "/"), s.replace("/", "\\")):
        if cand and cand not in out:
            out.append(cand)
    return out


# 在编译期把 panic location 中的构建机绝对路径重映射为通用前缀，避免泄露本机用户名/路径。
cargo_home = pathlib.Path(os.environ.get("CARGO_HOME") or (pathlib.Path.home() / ".cargo")).resolve()
rustup_home = pathlib.Path(os.environ.get("RUSTUP_HOME") or (pathlib.Path.home() / ".rustup")).resolve()

flags = []
if not os.environ.get("CARGO_ENCODED_RUSTFLAGS") and os.environ.get("RUSTFLAGS"):
    flags.extend(shlex.split(os.environ["RUSTFLAGS"]))

for src, dst in ((cargo_home, "/cargo"), (rustup_home, "/rustup"), (root.resolve(), "/src")):
    for v in path_variants(src):
        flags.append(f"--remap-path-prefix={v}={dst}")

env = dict(os.environ)
encoded = "\x1f".join(flags)
prev = env.get("CARGO_ENCODED_RUSTFLAGS")
env["CARGO_ENCODED_RUSTFLAGS"] = (prev + "\x1f" + encoded) if prev else encoded
env["MSYS2_ARG_CONV_EXCL"] = "*"

subprocess.run(
    [cargo_exe, "build", "--release", "--target", "wasm32-unknown-unknown", "--locked"],
    cwd=str(root), env=env, check=True,
)

meta = json.loads(subprocess.check_output(
    [cargo_exe, "metadata", "--format-version", "1", "--no-deps", "--locked"],
    cwd=str(root), env=env,
).decode("utf-8"))

manifest_target = os.path.normcase(str((root / "Cargo.toml").resolve()))
pkg = None
for candidate in meta["packages"]:
    if os.path.normcase(str(pathlib.Path(candidate["manifest_path"]).resolve())) == manifest_target:
        pkg = candidate
        break
if pkg is None:
    assert len(meta["packages"]) == 1, "无法从 cargo metadata 定位根包"
    pkg = meta["packages"][0]

pkg_name = pkg["name"]
pkg_version = pkg["version"]
assert pack["version"] == pkg_version, f"pack.json version {pack['version']} != Cargo.toml version {pkg_version}"

target_dir = pathlib.Path(meta["target_directory"])
wasm_path = target_dir / "wasm32-unknown-unknown" / "release" / (pkg_name.replace("-", "_") + ".wasm")
assert wasm_path.exists(), f"找不到编译产物: {wasm_path}"

wasm_rel = pack["entry"]["wasm32-unknown-unknown"]
out_name = f"{pack['id']}-{pack['version']}-wasm32-unknown-unknown.zip"
out_path = root / "dist" / out_name

with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
    z.write(root / "pack.json", "pack.json")
    z.write(root / "wasm.json", "wasm.json")
    z.write(wasm_path, wasm_rel)
    assets = root / "assets"
    if assets.is_dir():
        for f in sorted(assets.rglob("*")):
            if f.is_file():
                z.write(f, f.relative_to(root).as_posix())

with zipfile.ZipFile(out_path) as z:
    names = z.namelist()
    assert {"pack.json", "wasm.json", wasm_rel}.issubset(names), names
    assert all(not n.startswith("/") and ".." not in n and not n.startswith("ui/") and not n.startswith("\\") for n in names), names

assert out_path.stat().st_size <= 24 * 1024 * 1024, "ZIP 超过 24 MiB 上限"
assert wasm_path.stat().st_size <= 16 * 1024 * 1024, ".wasm 超过 16 MiB 上限"

# 打包产物 strings 泄露自检（动态取当前构建根与 cargo 目录路径 + 通用盘符特征，不硬编码本机特定名字）。
wasm_bytes = wasm_path.read_bytes()
runtime_needles = [
    str(root.resolve()).encode("utf-8"),
    str(root.resolve()).replace("/", "\\").encode("utf-8"),
    str(cargo_home).encode("utf-8"),
    b"Users\\", b"Users/", b"C:\\", b"D:\\",
]
for needle in set(runtime_needles):
    if len(needle) < 4:
        continue
    hits = wasm_bytes.count(needle)
    assert hits == 0, f"WASM 内嵌了疑似构建机绝对路径（长度 {len(needle)} 的特征命中 {hits} 处），拒绝打包"

digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
sha_path = out_path.parent / (out_name + ".sha256")
with open(sha_path, "w", encoding="utf-8", newline="\n") as f:
    f.write(f"{digest}  {out_name}\n")

print(f"已打包: {out_path} ({out_path.stat().st_size} bytes, sha256={digest[:16]}...)")
PY
