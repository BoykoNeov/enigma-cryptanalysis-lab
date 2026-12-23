#!/usr/bin/env bash
# Build the WASM core and embed it (base64) into the single-file browser app
# (index.html, the committed copy; web/ holds build output only).
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
cargo build --release --lib --target wasm32-unknown-unknown
mkdir -p web
cp target/wasm32-unknown-unknown/release/enigma.wasm web/enigma.wasm
python3 - <<'PY'
import base64, pathlib
wasm = pathlib.Path("web/enigma.wasm").read_bytes()
html = pathlib.Path("src/ui.html").read_text(encoding="utf-8")
assert "__WASM_B64__" in html
out = html.replace("__WASM_B64__", base64.b64encode(wasm).decode())
for dst in ("web/index.html", "index.html"):
    pathlib.Path(dst).write_text(out, encoding="utf-8")
print(f"index.html written ({len(out)//1024} KB, wasm {len(wasm)//1024} KB)")
PY
