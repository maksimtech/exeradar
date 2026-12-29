"""
Which PowerShell path B starts: the one in the folder Windows itself names as its
system folder, whatever the current folder, PATH and the environment say.

The other powershell.exe here are stand-ins built by the test. Each writes its own
path to a file when it is started and answers, without reading its input, that the
file asked about is signed by catalog: one that was listened to shows in the
verdict too. The real PowerShell is asked about a file of Windows and about a copy
of the committed sample without its signature.
"""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from exeradar import signature
from exeradar.cli import app
from exeradar.models import SignatureState

WINDOWS = sys.platform == "win32"
PROGRAM = "powershell.exe" if WINDOWS else "powershell"
MARKS = "EXERADAR_TEST_MARKS"
SIGNER = "CN=Stand-in"
ANSWER = json.dumps({"Status": "Valid", "Type": "Catalog", "Signer": SIGNER, "Stamper": ""})
# The rest of the path under the system folder, the same since Windows 7
BELOW = Path("WindowsPowerShell", "v1.0")

windows_only = pytest.mark.skipif(not WINDOWS, reason="path B is Windows PowerShell")

# Windows starts a bare name only from an .exe, so a script will not do there
CSHARP = f"""
using System; using System.IO; using System.Reflection;
class StandIn {{ static int Main() {{
  File.AppendAllText(Environment.GetEnvironmentVariable("{MARKS}"),
                     Assembly.GetExecutingAssembly().Location + Environment.NewLine);
  Console.Write({json.dumps(ANSWER)});
  return 0; }} }}
"""
SHELL = f"""#!/bin/sh
printf '%s\\n' "$0" >>"${MARKS}"
printf '%s' '{ANSWER}'
"""


@pytest.fixture(scope="session")
def stand_in(tmp_path_factory) -> Path:
    """The program every other powershell of this file is a copy of."""
    folder = tmp_path_factory.mktemp("stand-in")
    if not WINDOWS:
        program = folder / "standin"
        program.write_text(SHELL, encoding="utf-8", newline="\n")
        program.chmod(0o755)
        return program
    # The C# compiler that is part of Windows (.NET Framework 4)
    compiler = Path(os.environ["SYSTEMROOT"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
    source, program = folder / "standin.cs", folder / "standin.exe"
    source.write_text(CSHARP, encoding="utf-8")
    subprocess.run([str(compiler), "/nologo", f"/out:{program}", str(source)],
                   check=True, capture_output=True, timeout=120)
    return program


class Others:
    """The other powershell.exe of a test, and which of them were started."""

    def __init__(self, root: Path, stand_in: Path, monkeypatch):
        self.root, self.stand_in, self.monkeypatch = root, stand_in, monkeypatch
        self.marks = root / "marks.txt"

    def _put(self, folder: Path) -> Path:
        folder.mkdir(parents=True)
        return Path(shutil.copy(self.stand_in, folder / PROGRAM))

    def in_the_current_folder(self) -> Path:
        program = self._put(self.root / "downloads")
        self.monkeypatch.chdir(program.parent)
        return program

    def first_in_path(self) -> Path:
        program = self._put(self.root / "tools")
        self.monkeypatch.setenv("PATH", f"{program.parent}{os.pathsep}{os.environ['PATH']}")
        return program

    def under_another_windir(self, *more: str) -> Path:
        windows = self.root / "Windows"
        program = self._put(windows / "System32" / BELOW)
        for name in ("windir", *more):
            self.monkeypatch.setenv(name, str(windows))
        return program

    def everywhere(self) -> None:
        self.in_the_current_folder()
        self.first_in_path()
        self.under_another_windir()

    @property
    def started(self) -> list[Path]:
        if not self.marks.exists():
            return []
        return [Path(line) for line in self.marks.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def others(tmp_path, stand_in, monkeypatch) -> Others:
    made = Others(tmp_path, stand_in, monkeypatch)
    monkeypatch.setenv(MARKS, str(made.marks))
    # Set to anything, it changes how Windows looks a bare name up
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    return made


PLACES = ["in_the_current_folder", "first_in_path", "under_another_windir", "everywhere"]


def test_the_stand_in_leaves_a_mark_and_is_believed_when_it_is_asked(others):
    """The control: without it, "no mark" below could mean the stand-in does not work."""
    program = others.first_in_path()
    done = subprocess.run([str(program)], capture_output=True, timeout=30)

    assert others.started == [program]
    found = signature._catalog_answer(done.returncode, done.stdout.decode())
    assert found.state is SignatureState.CATALOG and found.signer == SIGNER


@windows_only
@pytest.mark.parametrize("place", ["in_the_current_folder", "first_in_path"])
def test_windows_starts_a_bare_name_from_there(others, place):
    """The control of those two places: asked for a bare name, the system does start the stand-in."""
    program = getattr(others, place)()
    subprocess.run(["powershell"], capture_output=True, timeout=30)

    assert others.started == [program]


@windows_only
@pytest.mark.parametrize("place", PLACES)
def test_an_unsigned_file_stays_unsigned(others, unsigned_pe_path, place):
    getattr(others, place)()

    found = signature.inspect(unsigned_pe_path)

    assert others.started == []
    assert found.state is SignatureState.UNSIGNED, found


@windows_only
@pytest.mark.parametrize("place", PLACES)
def test_a_catalog_signed_file_is_still_recognised(others, catalog_pe_path, place):
    getattr(others, place)()

    found = signature.inspect(catalog_pe_path)

    assert others.started == []
    assert found.state is SignatureState.CATALOG, found
    assert "Microsoft" in found.signer


@windows_only
def test_another_system_root_is_not_followed(others, unsigned_pe_path, catalog_pe_path):
    """PowerShell inherits the variable, and Windows PowerShell 5.1 does not load with a false one
    (error 8009001d, measured on 2026-12-28): the verdict may then be missing, never a wrong one."""
    others.under_another_windir("SystemRoot")

    unsigned, signed = signature.inspect(unsigned_pe_path), signature.inspect(catalog_pe_path)

    assert others.started == []
    assert unsigned.state in (SignatureState.UNSIGNED, SignatureState.UNKNOWN), unsigned
    assert signed.state in (SignatureState.CATALOG, SignatureState.UNKNOWN), signed


@windows_only
def test_a_path_without_powershell_is_no_obstacle(others, catalog_pe_path, monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path / "missing"))

    assert signature.inspect(catalog_pe_path).state is SignatureState.CATALOG


@windows_only
def test_a_file_named_by_a_relative_path_is_still_the_one_asked_about(others, catalog_pe_path):
    """The current folder is the caller's, and the name may count from there."""
    folder = others.in_the_current_folder().parent
    shutil.copy(catalog_pe_path, folder / "copy.exe")

    found = signature.inspect("copy.exe")

    assert found.state is SignatureState.CATALOG, found
    assert others.started == []


@windows_only
def test_the_system_folder_is_the_one_windows_names(others):
    real = Path(os.environ["SYSTEMROOT"], "System32")
    others.under_another_windir("SystemRoot")

    assert os.path.samefile(signature._system_folder(), real)


# ── no PowerShell to start: "I could not tell", never "not signed" ──────────


def _verified(path: Path):
    return CliRunner().invoke(app, ["verify", str(path)], terminal_width=300)


@windows_only
def test_a_system_folder_without_powershell_settles_nothing(others, unsigned_pe_path, tmp_path, monkeypatch):
    others.in_the_current_folder()
    others.first_in_path()
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(signature, "_system_folder", lambda: str(empty))

    found = signature.inspect(unsigned_pe_path)

    assert found.state is SignatureState.UNKNOWN and found.verified is None, found
    assert "could not be started" in found.detail
    assert _verified(unsigned_pe_path).exit_code == 2
    assert others.started == []


@windows_only
@pytest.mark.parametrize("answer", [0, 10_000], ids=["it failed", "the path does not fit"])
def test_windows_not_naming_its_folder_settles_nothing(others, unsigned_pe_path, monkeypatch, answer):
    """GetSystemDirectoryW answers 0 when it fails, and the length it needs when the buffer is too short."""
    others.in_the_current_folder()
    others.first_in_path()
    kernel32 = SimpleNamespace(GetSystemDirectoryW=lambda buffer, size: answer)
    monkeypatch.setattr(ctypes, "WinDLL", lambda *args, **kwargs: kernel32)

    found = signature.inspect(unsigned_pe_path)

    assert found.state is SignatureState.UNKNOWN and found.verified is None, found
    assert "could not be started" in found.detail
    assert _verified(unsigned_pe_path).exit_code == 2
    assert others.started == []


def _windows_that_answers(monkeypatch, length: int, folder: str = "") -> None:
    """GetSystemDirectoryW replaced by its two outcomes, so what is made of them is checked on every platform."""
    def get_system_directory(buffer, size):
        if folder:
            buffer.value = folder
        return length

    def win_dll(name, **kwargs):
        assert name == "kernel32"
        return SimpleNamespace(GetSystemDirectoryW=get_system_directory)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", win_dll, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 5, raising=False)


@pytest.mark.parametrize("folder", ["C:\\Windows\\system32", "D:\\" + "w" * 256], ids=["usual", "longest that fits"])
def test_the_folder_windows_answers_is_the_one_returned(monkeypatch, folder):
    _windows_that_answers(monkeypatch, len(folder), folder)

    assert signature._system_folder() == folder


@pytest.mark.parametrize("length", [0, 260, 10_000], ids=["it failed", "one too long", "far too long"])
def test_no_folder_is_made_up_when_windows_names_none(monkeypatch, length):
    _windows_that_answers(monkeypatch, length)

    with pytest.raises(OSError, match="did not name its system folder, error 5"):
        signature._system_folder()


@pytest.mark.skipif(WINDOWS, reason="the system folder exists only on Windows")
def test_off_windows_no_program_of_that_name_is_started(others, unsigned_pe_path):
    others.first_in_path()

    found = signature._catalog(unsigned_pe_path)

    assert others.started == []
    assert found.state is SignatureState.UNKNOWN, found
    assert "could not be started" in found.detail
