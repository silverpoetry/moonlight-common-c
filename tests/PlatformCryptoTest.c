#include <PlatformCrypto.h>

#include <stdio.h>
#include <string.h>

static int expect(int condition, const char* description) {
    if (condition) {
        return 0;
    }
    fprintf(stderr, "FAIL: %s\n", description);
    return 1;
}

static int testDerivation(void) {
    /* RFC 5869, test case 1. */
    const unsigned char expected[42] = {
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
        0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
        0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
        0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
        0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
        0x58, 0x65,
    };
    unsigned char key[22], salt[13], info[10], output[42];
    memset(key, 0x0b, sizeof(key));
    for (size_t i = 0; i < sizeof(salt); i++) {
        salt[i] = (unsigned char)i;
    }
    for (size_t i = 0; i < sizeof(info); i++) {
        info[i] = (unsigned char)(0xf0 + i);
    }
    return expect(PltHkdfSha256(key, sizeof(key), salt, sizeof(salt),
                               info, sizeof(info), output, sizeof(output)) &&
                  memcmp(output, expected, sizeof(output)) == 0,
                  "HKDF-SHA256 RFC 5869 vector");
}

static int testBlockEncryption(void) {
    /* FIPS 197, AES-128 example. */
    const unsigned char key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    };
    const unsigned char input[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    };
    const unsigned char expected[16] = {
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a,
    };
    unsigned char output[16];
    return expect(PltAesEcbEncryptBlock(key, sizeof(key), input, output) &&
                  memcmp(output, expected, sizeof(output)) == 0,
                  "AES-128 ECB FIPS 197 vector");
}

static int testAuthenticatedEncryption(void) {
    unsigned char key[16] = {0};
    unsigned char iv[12] = {0};
    unsigned char plain[16] = {0};
    const unsigned char expectedCipher[16] = {
        0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92,
        0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78,
    };
    const unsigned char expectedTag[16] = {
        0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd,
        0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf,
    };
    unsigned char encrypted[16], decrypted[16], tag[16];
    unsigned char aad[12] = {0x80, 0x61, 0, 1};
    int encryptedLength = 0, decryptedLength = 0;
    int failures = 0;
    PPLT_CRYPTO_CONTEXT encrypt = PltCreateCryptoContext();
    PPLT_CRYPTO_CONTEXT decrypt = PltCreateCryptoContext();
    if (encrypt == NULL || decrypt == NULL) {
        if (encrypt != NULL) PltDestroyCryptoContext(encrypt);
        if (decrypt != NULL) PltDestroyCryptoContext(decrypt);
        return expect(0, "Create crypto contexts");
    }

    failures += expect(PltEncryptMessage(encrypt, ALGORITHM_AES_GCM, 0,
                                        key, sizeof(key), iv, sizeof(iv), tag, sizeof(tag),
                                        plain, sizeof(plain), encrypted, &encryptedLength) &&
                       encryptedLength == sizeof(plain) &&
                       memcmp(encrypted, expectedCipher, sizeof(encrypted)) == 0 &&
                       memcmp(tag, expectedTag, sizeof(tag)) == 0,
                       "Legacy no-AAD AES-GCM NIST vector");
    failures += expect(PltDecryptMessage(decrypt, ALGORITHM_AES_GCM, 0,
                                        key, sizeof(key), iv, sizeof(iv), tag, sizeof(tag),
                                        encrypted, encryptedLength, decrypted, &decryptedLength) &&
                       decryptedLength == sizeof(plain) &&
                       memcmp(decrypted, plain, sizeof(plain)) == 0,
                       "Legacy no-AAD decryption");

    /* Reuse contexts with distinct packet nonces, as microphone uplink does. */
    for (int packet = 1; packet <= 3; packet++) {
        iv[11] = (unsigned char)packet;
        plain[0] = (unsigned char)packet;
        failures += expect(PltEncryptMessageEx(encrypt, ALGORITHM_AES_GCM, 0,
                                              key, sizeof(key), iv, sizeof(iv), aad, sizeof(aad),
                                              tag, sizeof(tag), plain, sizeof(plain),
                                              encrypted, &encryptedLength),
                           "Encrypt packet with authenticated header");
        failures += expect(PltDecryptMessageEx(decrypt, ALGORITHM_AES_GCM, 0,
                                              key, sizeof(key), iv, sizeof(iv), aad, sizeof(aad),
                                              tag, sizeof(tag), encrypted, encryptedLength,
                                              decrypted, &decryptedLength) &&
                           decryptedLength == sizeof(plain) &&
                           memcmp(decrypted, plain, sizeof(plain)) == 0,
                           "Decrypt packet with authenticated header");
    }
    aad[0] ^= 1;
    failures += expect(!PltDecryptMessageEx(decrypt, ALGORITHM_AES_GCM, 0,
                                            key, sizeof(key), iv, sizeof(iv), aad, sizeof(aad),
                                            tag, sizeof(tag), encrypted, encryptedLength,
                                            decrypted, &decryptedLength),
                       "Reject modified authenticated header");
    aad[0] ^= 1;
    tag[0] ^= 1;
    failures += expect(!PltDecryptMessageEx(decrypt, ALGORITHM_AES_GCM, 0,
                                            key, sizeof(key), iv, sizeof(iv), aad, sizeof(aad),
                                            tag, sizeof(tag), encrypted, encryptedLength,
                                            decrypted, &decryptedLength),
                       "Reject modified authentication tag");
    failures += expect(!PltEncryptMessageEx(encrypt, ALGORITHM_AES_GCM, 0,
                                            key, sizeof(key), iv, sizeof(iv), NULL, sizeof(aad),
                                            tag, sizeof(tag), plain, sizeof(plain), encrypted,
                                            &encryptedLength),
                       "Reject missing authenticated header data");
    PltDestroyCryptoContext(encrypt);
    PltDestroyCryptoContext(decrypt);
    return failures;
}

int main(void) {
    return testDerivation() + testBlockEncryption() + testAuthenticatedEncryption() == 0 ? 0 : 1;
}
