"""engine.cuda_runtime puts pip-installed CUDA 12 runtime DLL folders on PATH
before llama_cpp loads (deployment log F3). Runs offline on any OS."""
import os
import sys
import types

import pytest

from engine import cuda_runtime


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    monkeypatch.setattr(cuda_runtime, "_registered", [])


def _fake_pkg(monkeypatch, tmp_path, name):
    base = tmp_path / name.replace(".", "_")
    (base / "bin").mkdir(parents=True)
    mod = types.ModuleType(name)
    mod.__path__ = [str(base)]
    monkeypatch.setitem(sys.modules, name, mod)
    return str(base / "bin")


def test_noop_off_windows(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    assert cuda_runtime.register() == []


def test_noop_when_packages_missing(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(cuda_runtime, "cuda_runtime_dirs", lambda: [])
    assert cuda_runtime.register() == []


def test_prepends_bin_dirs_to_path_once(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "win32")
    rt = _fake_pkg(monkeypatch, tmp_path, "nvidia.cuda_runtime")
    bl = _fake_pkg(monkeypatch, tmp_path, "nvidia.cublas")
    monkeypatch.setattr(os, "add_dll_directory", lambda d: None, raising=False)
    monkeypatch.setenv("PATH", "existing_dir")

    assert cuda_runtime.register() == [rt, bl]
    parts = os.environ["PATH"].split(os.pathsep)
    assert parts[:2] == [rt, bl] and parts[-1] == "existing_dir"

    cuda_runtime.register()  # idempotent: PATH not duplicated
    assert os.environ["PATH"].split(os.pathsep).count(rt) == 1
