#include "../EIDAuthenticationPackage/PinlessCardFile.h"

#include <cassert>
#include <cstring>
#include <string>
#include <vector>

int main()
{
    const std::string good = "EIDCARD1\r\naccount=sample\r\ncredential=QQ==\r\n";
    auto validate = [](const std::string& input, const char* expectedAccount) {
        std::vector<char> buffer(input.begin(), input.end());
        buffer.push_back('\0');
        char* account = nullptr;
        char* credential = nullptr;
        const bool accepted = ParsePinlessCardFile(buffer.data(), input.size(), account, credential);
        assert(accepted == (expectedAccount != nullptr));
        if (accepted)
        {
            assert((account ? std::strcmp(account, expectedAccount) == 0 : !*expectedAccount));
            assert(std::strcmp(credential, "QQ==") == 0);
        }
    };
    validate(good, "sample");
    validate("EIDCARD1\ncredential=QQ==", "");
    validate(good + "pin=sample-only\r\n", nullptr);
    validate(good + "pin=\n", nullptr);
    validate(good + "credential=Qg==\n", nullptr);
    validate(good + "account=other\n", nullptr);
    validate(good + "unknown=field\n", nullptr);
    validate(good + std::string("\0pin=sample-only", 16), nullptr);
    validate("EIDCARD1\ncredential=\n", nullptr);
    validate("EIDCARD1\raccount=sample\ncredential=QQ==", nullptr);
}
