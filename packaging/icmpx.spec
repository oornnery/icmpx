# PyInstaller: one folder with two executables, `icmpx` (console) and `icmpx-gui` (windowed).
# Build from the repository root: pyinstaller --noconfirm packaging/icmpx.spec
import os

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = os.path.dirname(SPECPATH)  # the repository: where the `icmpx` package is

# ardor ships its renderer (JS, CSS) as package data; tuitela and icmpx import submodules lazily.
datas = collect_data_files("ardor")
hidden = collect_submodules("icmpx") + collect_submodules("tuitela") + collect_submodules("ardor")


def analysis(script):
    return Analysis([script], pathex=[ROOT], datas=datas, hiddenimports=hidden)


cli, gui = analysis("cli.py"), analysis("gui.py")
exes = [
    EXE(PYZ(a.pure), a.scripts, exclude_binaries=True, name=name, console=console)
    for a, name, console in ((cli, "icmpx", True), (gui, "icmpx-gui", False))
]


def binaries(a):
    # fontconfig comes from the system: a bundled copy older than /etc/fonts warns on every line it cannot read
    return [b for b in a.binaries if not os.path.basename(b[0]).startswith("libfontconfig.so")]


COLLECT(*exes, binaries(cli), cli.datas, binaries(gui), gui.datas, name="icmpx")
