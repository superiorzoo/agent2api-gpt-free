#!/usr/bin/env bash
# 构建并把 pack.json / wasm.json / <entry>.wasm / assets/ 平铺打成标准插件 ZIP。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cargo build --release --target wasm32-unknown-unknown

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
import json, pathlib, sys, zipfile, hashlib

root = pathlib.Path(sys.argv[1])
pack = json.loads((root / "pack.json").read_text(encoding="utf-8"))
pkg_name = None
for line in (root / "Cargo.toml").read_text(encoding="utf-8").splitlines():
    if line.strip().startswith("name") and "=" in line and pkg_name is None:
        pkg_name = line.split("=", 1)[1].strip().strip('"')
assert pkg_name, "无法从 Cargo.toml 解析 package.name"

import subprocess
meta = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--no-deps"], cwd=root).decode("utf-8"))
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
    assert all(not n.startswith("/") and ".." not in n and not n.startswith("ui/") for n in names), names

assert out_path.stat().st_size <= 24 * 1024 * 1024, "ZIP 超过 24 MiB 上限"
assert wasm_path.stat().st_size <= 16 * 1024 * 1024, ".wasm 超过 16 MiB 上限"

digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
(out_path.parent / (out_name + ".sha256")).write_text(f"{digest}  {out_name}\n", encoding="utf-8")
print(f"已打包: {out_path} ({out_path.stat().st_size} bytes, sha256={digest[:16]}...)")
PY
