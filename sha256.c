#include "sha256.h"
#include <string.h>
#include <stdio.h>

// Initial hash values (H) as specified in FIPS 180-4 Section 5.3.3
static const uint32_t H[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

// Round constants (K) as specified in FIPS 180-4 Section 4.2.2
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

// Helper macros for SHA-256 operations
#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define SHR(x, n) ((x) >> (n))
#define Ch(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define Maj(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define Sigma0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define Sigma1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define sigma0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ SHR(x, 3))
#define sigma1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ SHR(x, 10))

// Static helper function to process a single 512-bit message block
static void sha256_transform(SHA256_CTX *ctx, const uint8_t block[64])
{
    uint32_t W[64]; // Message schedule
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t T1, T2;
    int t;

    // Prepare the message schedule W[t] for t = 0 to 63
    // For t = 0 to 15: W[t] = M[t] (the 16 32-bit words of the message block)
    for (t = 0; t < 16; t++)
    {
        W[t] = (block[t * 4] << 24) | (block[t * 4 + 1] << 16) |
               (block[t * 4 + 2] << 8) | block[t * 4 + 3];
    }

    // For t = 16 to 63: W[t] = sigma1(W[t-2]) + W[t-7] + sigma0(W[t-15]) + W[t-16]
    // This expands the 16 words into 64 words for the compression function
    for (t = 16; t < 64; t++)
    {
        W[t] = sigma1(W[t - 2]) + W[t - 7] + sigma0(W[t - 15]) + W[t - 16];
    }

    // Initialize the working variables with the current hash values
    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    // Main compression loop - 64 rounds
    for (t = 0; t < 64; t++)
    {
        T1 = h + Sigma1(e) + Ch(e, f, g) + K[t] + W[t];
        T2 = Sigma0(a) + Maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + T1;
        d = c;
        c = b;
        b = a;
        a = T1 + T2;
    }

    // Add the compressed chunk to the current hash value
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

// Initialize SHA-256 context
void sha256_init(SHA256_CTX *ctx)
{
    // Initialize hash values with the initial hash values from FIPS 180-4
    for (int i = 0; i < 8; i++)
    {
        ctx->state[i] = H[i];
    }
    ctx->bitcount = 0;
    ctx->buffer_len = 0;
}

// Update SHA-256 context with new data
void sha256_update(SHA256_CTX *ctx, const uint8_t *data, size_t len)
{
    size_t i = 0;

    // Update bit count
    ctx->bitcount += len * 8;

    // If we have leftover bytes in buffer, try to fill it
    if (ctx->buffer_len > 0)
    {
        size_t fill = 64 - ctx->buffer_len;
        if (len >= fill)
        {
            memcpy(ctx->buffer + ctx->buffer_len, data, fill);
            sha256_transform(ctx, ctx->buffer);
            ctx->buffer_len = 0;
            i = fill;
        }
        else
        {
            memcpy(ctx->buffer + ctx->buffer_len, data, len);
            ctx->buffer_len += len;
            return;
        }
    }

    // Process complete 64-byte blocks
    while (i + 64 <= len)
    {
        sha256_transform(ctx, data + i);
        i += 64;
    }

    // Store remaining bytes in buffer
    if (i < len)
    {
        ctx->buffer_len = len - i;
        memcpy(ctx->buffer, data + i, ctx->buffer_len);
    }
}

// Finalize SHA-256 hash and produce digest
void sha256_final(SHA256_CTX *ctx, uint8_t *digest)
{
    uint8_t msglen[8];
    size_t pad_len;

    /*
     * Padding process as per FIPS 180-4 Section 5.1.1:
     * 1. Append a single '1' bit to the end of the message
     * 2. Append k zero bits, where k is the smallest non-negative solution to
     *    the congruence l + 1 + k ≡ 448 (mod 512), where l is the length in bits
     * 3. Append the 64-bit big-endian representation of the original message length
     */

    // Convert bit count to big-endian 64-bit representation
    for (int i = 0; i < 8; i++)
    {
        msglen[i] = (ctx->bitcount >> (8 * (7 - i))) & 0xff;
    }

    // Step 1: Append the '1' bit (0x80 = 10000000 in binary)
    sha256_update(ctx, (uint8_t[]){0x80}, 1);

    // Step 2: Pad with zeros until we have 56 bytes (448 bits) in the current block
    // This leaves 8 bytes for the message length
    pad_len = (ctx->buffer_len < 56) ? (56 - ctx->buffer_len) : (64 + 56 - ctx->buffer_len);
    if (pad_len > 0)
    {
        uint8_t padding[64] = {0}; // Zero-initialized padding
        sha256_update(ctx, padding, pad_len);
    }

    // Step 3: Append the original message length as 64-bit big-endian
    sha256_update(ctx, msglen, 8);

    // Convert final hash values to big-endian byte array
    for (int i = 0; i < 8; i++)
    {
        digest[i * 4] = (ctx->state[i] >> 24) & 0xff;
        digest[i * 4 + 1] = (ctx->state[i] >> 16) & 0xff;
        digest[i * 4 + 2] = (ctx->state[i] >> 8) & 0xff;
        digest[i * 4 + 3] = ctx->state[i] & 0xff;
    }
}

// Main function for testing with "abc"
int main()
{
    SHA256_CTX ctx;
    uint8_t digest[SHA256_DIGEST_SIZE];
    const char *test_string = "abc";

    // Expected SHA-256 hash for "abc"
    uint8_t expected[SHA256_DIGEST_SIZE] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};

    // Initialize SHA-256 context
    sha256_init(&ctx);

    // Process the string "abc"
    sha256_update(&ctx, (const uint8_t *)test_string, strlen(test_string));

    // Finalize the hash
    sha256_final(&ctx, digest);

    // Print the computed hash
    printf("Computed hash: ");
    for (int i = 0; i < SHA256_DIGEST_SIZE; i++)
    {
        printf("%02x", digest[i]);
        if ((i + 1) % 4 == 0)
            printf(" ");
    }
    printf("\n");

    printf("Expected hash: ");
    for (int i = 0; i < SHA256_DIGEST_SIZE; i++)
    {
        printf("%02x", expected[i]);
        if ((i + 1) % 4 == 0)
            printf(" ");
    }
    printf("\n");

    // Compare with expected result
    if (memcmp(digest, expected, SHA256_DIGEST_SIZE) == 0)
    {
        printf("SUCCESS: SHA-256 implementation is correct!\n");
        return 0;
    }
    else
    {
        printf("FAILURE: SHA-256 implementation is incorrect!\n");
        return 1;
    }
}
