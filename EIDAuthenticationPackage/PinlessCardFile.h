#pragma once

#include <cstddef>
#include <cstring>

// Splits an EIDCARD1 file in place. The caller reserves one byte at the end for NUL.
// The legacy file interface accepts an encrypted credential and an optional account, never a PIN.
inline bool ParsePinlessCardFile(char* text, std::size_t size, char*& account, char*& credential)
{
    account = credential = nullptr;
    if (!text || !size || std::memchr(text, '\0', size))
    {
        return false;
    }
    char* const end = text + size;
    *end = '\0';
    bool header = false;
    for (char* line = text; line < end;)
    {
        char* newline = static_cast<char*>(std::memchr(line, '\n', end - line));
        char* lineEnd = newline ? newline : end;
        if (newline && lineEnd > line && lineEnd[-1] == '\r')
        {
            --lineEnd;
        }
        if (std::memchr(line, '\r', lineEnd - line))
        {
            return false;
        }
        *lineEnd = '\0';
        if (!header)
        {
            if (std::strcmp(line, "EIDCARD1") != 0)
            {
                return false;
            }
            header = true;
        }
        else if (!account && std::strncmp(line, "account=", 8) == 0 && line[8])
        {
            account = line + 8;
        }
        else if (!credential && std::strncmp(line, "credential=", 11) == 0 && line[11])
        {
            credential = line + 11;
        }
        else
        {
            return false;
        }
        line = newline ? newline + 1 : end;
    }
    return credential != nullptr;
}
