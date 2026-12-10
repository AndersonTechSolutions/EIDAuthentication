"""Compile smart-card callbacks and retry logic against simulated Windows interfaces."""

import os
from pathlib import Path
import re
import subprocess
import tempfile

tests = Path(__file__).resolve().parent
provider = (tests.parent / "EIDCredentialProvider/CEIDProvider.cpp").read_text()
factory = (tests.parent / "EIDCardLibrary/CContainerHolderFactory.cpp").read_text()


def function_definition(source, name):
    return re.search(rf"^[^\n]* {name}\(.*?^}}", source, re.M | re.S)[0]


def retry_code():
    start = factory.index("\t// another application")
    end = factory.index("\tDWORD dwFlags = CRYPT_FIRST;", start)
    utils = (tests.parent / "EIDCardLibrary/CertificateUtilities.cpp").read_text()
    presence_check = function_definition(utils, "SchIsCardInReader")
    return function_definition(utils, "SchContextMatchesReader") + "\n" + presence_check + """
BOOL AcquireForTest(BOOL fTrackInsertion, USHORT ActivityCount) {
    HCRYPTPROV HCryptProv;
    BOOL bStatus;
    wchar_t szMainContainerName[] = L"ICC";
    LPCTSTR szProviderName = L"provider";
    LPCTSTR szReaderName = L"ICC";
""" + factory[start:end] + "    return bStatus;\n}\n"


def notifier_code():
    notifier = (tests.parent / "EIDCardLibrary/CSmartCardNotifier.cpp").read_text()
    start = notifier.index("\t\t\t\t// pvUserData holds")
    end = notifier.index("rgscState[dwI].dwCurrentState = rgscState[dwI].dwEventState;", start)
    return """
void ObserveReader(SCARD_READERSTATE& sample, BOOL fInitialScan) {
    SCARD_READERSTATE* rgscState = &sample;
    const DWORD dwI = 0;
    const SCARDCONTEXT _hSCardContext = 1;
    LONG Status;
""" + notifier[start:end] + "rgscState[dwI].dwCurrentState = rgscState[dwI].dwEventState;\n}\n"


def pin_and_container_code():
    stored = (tests.parent / "EIDCardLibrary/StoredCredentialManagement.cpp").read_text()
    pin = function_definition(stored, "CStoredCredentialManager::GetResponseFromCryptedChallenge")
    start = factory.index("std::basic_string<TCHAR> containerName(szWideContainerName);")
    end = factory.index("\n\t\t\t{\n\t\t\t\tfor (DWORD", start)
    return pin + r"""
BOOL ReopenForTest() {
    HCRYPTPROV hProv = 0;
    BOOL fTrackInsertion = TRUE;
    LPCTSTR szWideContainerName = L"native";
    LPCTSTR szMainContainerName = L"\\\\.\\ICC\\";
    LPCTSTR szReaderName = L"ICC";
    LPCTSTR szProviderName = L"provider";
""" + factory[start:end] + " { return TRUE; }\n    return FALSE;\n}\n"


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
        function_definition(provider, "CEIDProvider::Callback") + "\n"
        + function_definition(provider, "CEIDProvider::GetCredentialCount") + "\n"
        + function_definition(provider, "CEIDProvider::GetCredentialAt"),
    )
    retry_result = simulate(
        "AutoLogonRetrySimulation.cpp", "autologon-retry.inc", retry_code() + notifier_code() + pin_and_container_code(),
    )
    raise SystemExit(provider_result or retry_result)
