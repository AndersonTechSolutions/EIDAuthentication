"""Compile smart-card callbacks and retry logic against simulated Windows interfaces."""

import os
from pathlib import Path
import re
import subprocess
import tempfile

tests = Path(__file__).resolve().parent
provider = (tests.parent / "EIDCredentialProvider/CEIDProvider.cpp").read_text()
factory = (tests.parent / "EIDCardLibrary/CContainerHolderFactory.cpp").read_text()


def provider_method(name):
    return re.search(rf"^[^\n]* CEIDProvider::{name}\(.*?^}}", provider, re.M | re.S)[0]


def retry_code():
    start = factory.index("\t// another application")
    end = factory.index("\tDWORD dwFlags = CRYPT_FIRST;", start)
    return """
BOOL AcquireForTest() {
    HCRYPTPROV HCryptProv;
    BOOL bStatus;
    wchar_t szMainContainerName[] = L"ICC";
    LPCTSTR szProviderName = L"provider";
""" + factory[start:end] + "    return bStatus;\n}\n"


def simulate(source, include, code):
    with tempfile.TemporaryDirectory() as temp:
        (Path(temp) / include).write_text(code)
        binary = Path(temp) / "simulation"
        subprocess.run(
            [os.environ.get("CXX", "g++"), "-std=c++17", "-I", temp,
             str(tests / source), "-o", str(binary)],
            check=True,
        )
        return subprocess.run([str(binary)]).returncode


if __name__ == "__main__":
    provider_result = simulate(
        "AutoLogonSimulation.cpp", "autologon-provider.inc",
        provider_method("Callback") + "\n" + provider_method("GetCredentialCount"),
    )
    retry_result = simulate(
        "AutoLogonRetrySimulation.cpp", "autologon-retry.inc", retry_code(),
    )
    raise SystemExit(provider_result or retry_result)
