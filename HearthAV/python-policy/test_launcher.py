#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Temporary, unprivileged CPython launch tests. Every script is an inert print fixture."""
import os
from pathlib import Path
import py_compile
import shutil
import subprocess
import tempfile
import unittest
import zipfile


HERE = Path(__file__).resolve().parent
BUILD = HERE / "build.sh"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
DENIAL = "HearthAV: blocked Python execution from Downloads"
REFUSAL = "HearthAV: cannot verify Python execution policy"
FIXTURE = 'print("ran fixture")\n'
# No test switch or HOME override is present in the installed program.
HARNESS = r"""
#define main installed_main
#include "launcher.c"
#undef main
int main(int argc, char **argv) {
    return launch(argc, argv, TEST_HOME);
}
"""


class Launcher(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        cls.home = cls.root / "account"
        cls.home.mkdir()
        cls.program = cls.root / "hearth-python3"
        cls.bin = cls.root / "bin"
        cls.bin.mkdir()
        cls.python = cls.bin / "python3"
        cls.python.symlink_to(cls.program)
        fixture = cls.root / "fixture.c"
        fixture.write_text(HARNESS)

        def options(*args):
            return subprocess.check_output(["/usr/bin/python3-config", *args],
                                           env=ENV, text=True).split()

        subprocess.run(["/usr/bin/cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-D_FORTIFY_SOURCE=2", f'-DTEST_HOME="{cls.home}"', f"-I{HERE}",
                        *options("--includes"), str(fixture), "-o", str(cls.program),
                        *options("--embed", "--ldflags")], check=True, env=ENV)

    def setUp(self):
        self.downloads = self.home / "Downloads"
        self.downloads.mkdir()
        self.addCleanup(shutil.rmtree, self.downloads)
        self.safe = self.home / "Downloads-allowed"
        self.safe.mkdir()
        self.addCleanup(shutil.rmtree, self.safe)
        self.target = self.downloads / "sample.py"
        self.target.write_text(FIXTURE)

    def invoke(self, *args, executable=None, cwd=None, env=None, stdin=None, data=None):
        options = ENV | {"HOME": str(self.home), "PATH": str(self.bin) + ":" + ENV["PATH"]}
        return subprocess.run([executable or self.python, *args], env=options | (env or {}),
                              stdin=stdin, input=data, capture_output=True, text=True,
                              cwd=cwd or self.home, timeout=10)

    def allowed(self, *args, **kwargs):
        result = self.invoke(*args, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("HearthAV:", result.stderr)
        return result.stdout.strip()

    def denied(self, *args, diagnostic=DENIAL, **kwargs):
        result = self.invoke(*args, **kwargs)
        self.assertNotEqual(result.returncode, 0, (args, result))
        self.assertNotIn("ran fixture", result.stdout)
        self.assertIn(diagnostic, result.stderr)

    def test_build_no_clobber(self):
        output = self.root / "installed"
        subprocess.run([BUILD, output], check=True, env=ENV)
        original = output.read_bytes()
        for other in (output, Path("relative")):
            result = subprocess.run([BUILD, other], env=ENV, cwd=self.root, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
        self.assertEqual(output.read_bytes(), original)
        self.assertFalse((self.root / "relative").exists())

    def test_direct_scripts_flags_and_passwd_scope(self):
        for args in ((self.target,), ("-IBS", self.target), ("--", "Downloads/sample.py"),
                     ("-OO", "-X", "utf8", self.target, "argument"),
                     ("-B", "sample.py")):
            with self.subTest(args=args):
                self.denied(*args, env={"HOME": str(self.safe)},
                            cwd=self.downloads if args[-1] == "sample.py" else self.home)
        other = self.downloads / "a note — 無.txt"
        other.write_text(FIXTURE)
        self.denied(other)

    def test_alias_and_path_parent(self):
        alias = self.safe / "alias"
        alias.symlink_to(self.downloads)
        self.denied(alias / "sample.py")
        link = self.safe / "source"
        link.symlink_to(self.target)
        self.denied(link)
        self.denied(self.safe / ".." / "Downloads" / "sample.py")
        with self.target.open() as f:
            self.denied("/proc/self/fd/0", stdin=f)

    def test_script_elsewhere_and_arguments(self):
        program = self.safe / "run.py"
        program.write_text("import sys; print(sys.argv[1])")
        self.assertEqual(self.allowed("-I", program, self.target), str(self.target))
        self.assertEqual(self.allowed("-c", "import json; print(json.dumps(9))",
                                      cwd=self.downloads), "9")
        self.assertEqual(self.allowed("-m", "json.tool", data="73"), "73")

    def test_ordinary_source_csv_zip_reads(self):
        (self.downloads / "table.csv").write_text("one,two\n")
        with zipfile.ZipFile(self.downloads / "archive.zip", "w") as archive:
            archive.writestr("item.py", FIXTURE)
        code = """
import ast, csv, pathlib, zipfile
base = pathlib.Path('Downloads')
p = base / 'sample.py'
source = p.read_text()
ast.parse(source, str(p))
assert open(p, 'rb').read() == source.encode()
with (base / 'table.csv').open() as stream:
    assert next(csv.reader(stream)) == ['one','two']
with zipfile.ZipFile(base / 'archive.zip') as archive:
    assert archive.read('item.py') == source.encode()
print("read")
"""
        self.assertEqual(self.allowed("-c", code), "read")

    def test_directed_stdin_and_data(self):
        with self.target.open() as stream:
            self.denied("-", stdin=stream)
            stream.seek(0)
            self.assertEqual(self.allowed("-c", "import sys; print(len(sys.stdin.read()))",
                                          stdin=stream), str(len(FIXTURE)))
        self.assertEqual(self.allowed("-", data='print("pipe")'), "pipe")

    def test_import_module_and_runpy(self):
        for args in (("-c", "import sample"), ("-m", "sample"),
                     ("-c", "import runpy; runpy.run_path('Downloads/sample.py')")):
            with self.subTest(args=args):
                self.denied(*args, env={"PYTHONPATH": str(self.downloads)})
        self.assertFalse((self.downloads / "__pycache__").exists())
        self.denied("-c", "exec(compile('print(42)', 'Downloads/sample.py', 'exec'))")

    def test_code_open_and_sourceless_bytecode(self):
        self.denied("-c", "import io; io.open_code('Downloads/sample.py')")
        pyc = self.downloads / "module.pyc"
        py_compile.compile(str(self.target), cfile=str(pyc), dfile="elsewhere.py", doraise=True)
        self.denied(pyc)
        self.denied("-c", "import module", env={"PYTHONPATH": str(self.downloads)})
        self.assertEqual(self.allowed("-c", "print(len(open('Downloads/module.pyc', 'rb').read()))"),
                         str(pyc.stat().st_size))

    def test_startup_import_and_cached_source(self):
        (self.downloads / "sitecustomize.py").write_text(FIXTURE)
        env = {"PYTHONPATH": str(self.downloads)}
        result = self.invoke("-c", "print('ready')", env=env)
        self.assertEqual(result.stdout.strip(), "ready")
        self.assertIn(DENIAL, result.stderr)
        self.assertNotIn("ran fixture", result.stdout)
        self.assertFalse((self.downloads / "__pycache__").exists())
        py_compile.compile(str(self.target), doraise=True)
        self.denied("-S", "-c", "import sample", env=env)
        self.assertEqual(self.allowed("-I", "-c", "print('isolated')", env=env), "isolated")

    def test_explicit_library_name_and_system_lookup(self):
        self.denied("-c", "import ctypes; ctypes.CDLL('Downloads/sample.py')")
        code = "import ctypes; ctypes.CDLL(None); ctypes.CDLL('libc.so.6'); print('loaded')"
        self.assertEqual(self.allowed("-c", code, cwd=self.downloads), "loaded")

    def test_ordinary_import_and_zip_data_in_downloads_cwd(self):
        (self.safe / "ordinary.py").write_text(FIXTURE)
        self.assertEqual(self.allowed("-c", "import ordinary", cwd=self.safe), "ran fixture")
        with zipfile.ZipFile(self.downloads / "data.zip", "w") as archive:
            archive.writestr("row", "CSV")
        code = "import zipfile; print(zipfile.ZipFile('data.zip').read('row').decode())"
        self.assertEqual(self.allowed("-c", code, cwd=self.downloads), "CSV")

    def test_zip_entry_and_directory(self):
        (self.downloads / "__main__.py").write_text(FIXTURE)
        self.denied(self.downloads)
        app = self.downloads / "demo.pyz"
        with zipfile.ZipFile(app, "w") as archive:
            archive.writestr("__main__.py", FIXTURE)
            archive.writestr("zipped.py", FIXTURE)
        self.denied(app)
        self.denied("-c", "import zipped", env={"PYTHONPATH": str(app)})
        clean = self.safe / "outside.pyz"
        app.rename(clean)
        self.assertEqual(self.allowed(clean), "ran fixture")

    def test_session_path_preserves_executable(self):
        code = "import sys; print(sys.executable)"
        self.assertEqual(self.allowed("-I", "-c", code, executable="python3"), str(self.python))
        self.denied(self.target, executable="python3")
        self.denied("-c", "import subprocess,sys; sys.exit(subprocess.call([sys.executable,"
                          " 'Downloads/sample.py']))")

    def test_virtual_environment(self):
        venv = self.safe / "env"
        self.allowed("-m", "venv", "--without-pip", venv)
        python = venv / "bin" / "python3"
        code = "import sys, json; print(sys.prefix); print(sys.executable)"
        result = self.allowed("-I", "-c", code, executable=python)
        self.assertEqual(result.splitlines(), [str(venv), str(python)])
        self.denied(self.target, executable=python)

    def test_missing_or_redirected_root(self):
        old = self.safe / "old"
        self.downloads.rename(old)
        try:
            self.assertEqual(self.allowed("-c", "print(42)"), "42")
            self.downloads.symlink_to(old)
            self.denied("-c", "print(42)", diagnostic=REFUSAL)
        finally:
            self.downloads.unlink(missing_ok=True)
            old.rename(self.downloads)


if __name__ == "__main__":
    unittest.main()
