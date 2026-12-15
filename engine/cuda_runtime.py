"""
Make the CUDA 12 runtime DLLs visible to llama-cpp-python on Windows.

Why this exists (deployment log F3): the prebuilt llama-cpp-python CUDA wheel
(cu124) links against cudart64_12.dll / cublas64_12.dll / cublasLt64_12.dll.
These come from the CUDA 12 runtime, not the NVIDIA driver. A machine with no
CUDA toolkit, or with a different major version (e.g. CUDA 13), cannot load
the wheel: "Could not find module llama.dll (or one of its dependencies)".

setup.ps1 installs the runtime as pip packages (nvidia-cuda-runtime-cu12,
nvidia-cublas-cu12) inside the project's venv, so Fortis does not depend on
whatever CUDA toolkit the machine has. llama-cpp-python resolves dependent
DLLs through PATH (os.add_dll_directory alone was verified NOT to be enough),
so both are set here.

Safe everywhere: a no-op on non-Windows platforms or when the packages are
absent (CPU-only installs). Must run before `import llama_cpp`.
"""
import os
import sys
from typing import List

_PACKAGES = ("nvidia.cuda_runtime", "nvidia.cublas")
_registered: List[str] = []


def cuda_runtime_dirs() -> List[str]:
    """bin/ folders of the pip-installed CUDA 12 runtime packages that exist."""
    import importlib

    dirs = []
    for name in _PACKAGES:
        try:
            mod = importlib.import_module(name)
        except Exception:
            continue
        for base in list(getattr(mod, "__path__", [])):
            path = os.path.join(base, "bin")
            if os.path.isdir(path):
                dirs.append(path)
    return dirs


def register() -> List[str]:
    """Put the CUDA 12 runtime folders on the DLL search path. Idempotent.
    Returns the folders that were registered (empty when not applicable)."""
    if sys.platform != "win32":
        return []
    if _registered:
        return list(_registered)
    dirs = cuda_runtime_dirs()
    if not dirs:
        return []
    current = os.environ.get("PATH", "")
    missing = [d for d in dirs if d not in current.split(os.pathsep)]
    if missing:
        os.environ["PATH"] = os.pathsep.join(missing + [current])
    for d in dirs:
        try:
            os.add_dll_directory(d)
        except (OSError, AttributeError):
            pass
    _registered.extend(dirs)
    return list(_registered)
