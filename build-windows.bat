@echo off
rem Build the desktop executables on Windows (requires Rust: https://rustup.rs)
cargo build --release
copy /Y target\release\enigma.exe enigma.exe
copy /Y target\release\enigma-gui.exe enigma-gui.exe
echo.
echo Built enigma.exe (CLI) and enigma-gui.exe (double-click for the GUI).
pause
