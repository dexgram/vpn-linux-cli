// DexGram extension for TrustTunnelClient 1.3.0. SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <cstdio>
#include <string>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

namespace dexgram {

// No configuration path or credentials are passed in the argument vector.
// Keep the pipe open after the frame. EOF requests a normal client shutdown.
inline bool read_config(std::string &config) {
#ifdef _WIN32
    if (_setmode(_fileno(stdin), _O_BINARY) == -1) {
        return false;
    }
#endif
    std::puts("DGTT/1");
    std::fflush(stdout);
    uint8_t header[4];
    if (std::fread(header, 1, sizeof(header), stdin) != sizeof(header)) {
        return false;
    }
    uint32_t length = 0;
    for (uint8_t byte : header) {
        length = (length << 8) | byte;
    }
    if (length == 0 || length > 4 * 1024 * 1024) {
        return false;
    }
    config.resize(length);
    return std::fread(config.data(), 1, length, stdin) == length;
}

} // namespace dexgram
