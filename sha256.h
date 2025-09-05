#ifndef SHA256_H
#define SHA256_H

#include <stdint.h>
#include <stddef.h>

#define SHA256_DIGEST_SIZE 32

typedef struct
{
    uint32_t state[8];  // The eight 32-bit H registers (a, b, c, d, e, f, g, h)
    uint64_t bitcount;  // Total message bit count
    uint8_t buffer[64]; // Buffer for unprocessed data (512-bit block)
    size_t buffer_len;  // Current number of bytes in buffer
} SHA256_CTX;

// Public API function prototypes
void sha256_init(SHA256_CTX *ctx);
void sha256_update(SHA256_CTX *ctx, const uint8_t *data, size_t len);
void sha256_final(SHA256_CTX *ctx, uint8_t *digest);

#endif /* SHA256_H */
