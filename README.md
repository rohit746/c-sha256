# SHA-256 Implementation in C

A complete implementation of the SHA-256 cryptographic hash function in C, strictly following the FIPS 180-4 standard.

## Overview

This implementation provides a secure and standards-compliant SHA-256 hash function with a clean, easy-to-use API. The code is written in pure C with no external dependencies beyond the standard library.

## Features

- **FIPS 180-4 Compliant**: Follows the official SHA-256 specification exactly
- **Clean API**: Simple three-function interface for initialization, updating, and finalization
- **Well Documented**: Comprehensive comments explaining the algorithm and implementation details
- **Tested**: Includes test cases with known test vectors
- **Portable**: Pure C code that compiles on any platform with a C compiler

## Files

- `sha256.h` - Header file with public API definitions
- `sha256.c` - Complete implementation with test main function
- `README.md` - This documentation
- `Makefile` - Build configuration

## API Reference

### Data Types

```c
typedef struct {
    uint32_t state[8];      // The eight 32-bit H registers
    uint64_t bitcount;      // Total message bit count
    uint8_t buffer[64];     // Buffer for unprocessed data
    size_t buffer_len;      // Current number of bytes in buffer
} SHA256_CTX;
```

### Functions

#### `void sha256_init(SHA256_CTX *ctx)`
Initializes a new SHA-256 context with the standard initial hash values.

**Parameters:**
- `ctx` - Pointer to the SHA-256 context to initialize

#### `void sha256_update(SHA256_CTX *ctx, const uint8_t *data, size_t len)`
Processes input data and updates the hash state. Can be called multiple times to hash data in chunks.

**Parameters:**
- `ctx` - Pointer to the SHA-256 context
- `data` - Pointer to the input data to hash
- `len` - Length of the input data in bytes

#### `void sha256_final(SHA256_CTX *ctx, uint8_t *digest)`
Finalizes the hash computation, applies padding, and produces the final 256-bit (32-byte) digest.

**Parameters:**
- `ctx` - Pointer to the SHA-256 context
- `digest` - Pointer to a 32-byte buffer to store the resulting hash

## Usage Example

```c
#include "sha256.h"
#include <string.h>
#include <stdio.h>

int main() {
    SHA256_CTX ctx;
    uint8_t digest[SHA256_DIGEST_SIZE];
    const char *message = "Hello, World!";
    
    // Initialize context
    sha256_init(&ctx);
    
    // Process the message
    sha256_update(&ctx, (const uint8_t *)message, strlen(message));
    
    // Get the final hash
    sha256_final(&ctx, digest);
    
    // Print the result
    printf("SHA-256: ");
    for (int i = 0; i < SHA256_DIGEST_SIZE; i++) {
        printf("%02x", digest[i]);
    }
    printf("\n");
    
    return 0;
}
```

## Building

### Using Make
```bash
make
```

### Manual Compilation
```bash
gcc -o sha256_test sha256.c -Wall -Wextra
```

## Testing

Run the included test:
```bash
./sha256_test
```

The test hashes the string "abc" and verifies it produces the expected result:
```
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

## Algorithm Details

This implementation follows the SHA-256 algorithm as specified in FIPS 180-4:

1. **Preprocessing**: Messages are padded to a multiple of 512 bits
2. **Parsing**: The padded message is parsed into 512-bit message blocks
3. **Setting Initial Hash Value**: Eight 32-bit working variables are initialized
4. **Hash Computation**: Each message block is processed through 64 rounds of operations
5. **Output**: The final hash value is the concatenation of the eight working variables

### Key Components

- **Message Schedule**: Expands each 512-bit block into 64 32-bit words
- **Compression Function**: 64 rounds of logical operations using SHA-256 constants
- **Padding**: Ensures messages are properly formatted according to the standard

## Security Notes

This implementation is suitable for:
- Cryptographic applications requiring SHA-256
- Data integrity verification
- Digital signatures
- Password hashing (with proper salting)

## Standards Compliance

- **FIPS 180-4**: Secure Hash Standard (SHS)
- **RFC 6234**: US Secure Hash Algorithms

## License

This code is provided for educational and practical use. Please ensure compliance with your local regulations when using cryptographic software.

## Contributing

Contributions are welcome! Please ensure any changes maintain FIPS 180-4 compliance and include appropriate tests.
