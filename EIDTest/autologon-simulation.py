"""Compile the provider callbacks against simulated Windows and card interfaces."""

import os
from pathlib import Path
import re
import subprocess
import tempfile

tests = Path(__file__).resolve().parent
source = (tests.parent / "EIDCredentialProvider/CEIDProvider.cpp").read_text()


def provider_method(name):
    return re.search(rf"^[^\n]* CEIDProvider::{name}\(.*?^}}", source, re.M | re.S)[0]


with tempfile.TemporaryDirectory() as temp:
    generated = Path(temp) / "autologon-provider.inc"
    generated.write_text(provider_method("Callback") + "\n" + provider_method("GetCredentialCount"))
    binary = Path(temp) / "autologon-simulation"
    subprocess.run(
        [os.environ.get("CXX", "g++"), "-std=c++17", "-I", temp,
         str(tests / "AutoLogonSimulation.cpp"), "-o", str(binary)],
        check=True,
    )
    raise SystemExit(subprocess.run([str(binary)]).returncode)
