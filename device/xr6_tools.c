/* XR-iOS6 maintenance identity and SHA helper.
 * Identity portion adapted from XR-iOS26 (MIT License, Copyright (c) Peterdobby).
 */
#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int print_identity(void) {
    io_registry_entry_t root = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/");
    if (!root) return 20;
    CFTypeRef target = IORegistryEntryCreateCFProperty(root, CFSTR("target-type"), kCFAllocatorDefault, 0);
    CFTypeRef ecid = NULL;
    io_registry_entry_t chosen = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/chosen");
    if (chosen) {
        ecid = IORegistryEntryCreateCFProperty(chosen, CFSTR("unique-chip-id"), kCFAllocatorDefault, 0);
        IOObjectRelease(chosen);
    }
    if (!ecid) {
        ecid = IORegistryEntryCreateCFProperty(root, CFSTR("unique-chip-id"), kCFAllocatorDefault, 0);
    }
    IOObjectRelease(root);
    if (!ecid || CFGetTypeID(ecid) != CFDataGetTypeID() || CFDataGetLength(ecid) != 8 || !target) {
        if (ecid) CFRelease(ecid);
        if (target) CFRelease(target);
        return 21;
    }
    const UInt8 *bytes = CFDataGetBytePtr((CFDataRef)ecid);
    int valid = 0;
    if (CFGetTypeID(target) == CFDataGetTypeID()) {
        const UInt8 *name = CFDataGetBytePtr((CFDataRef)target);
        valid = CFDataGetLength((CFDataRef)target) >= 4 && memcmp(name, "N841", 4) == 0;
    } else if (CFGetTypeID(target) == CFStringGetTypeID()) {
        char name[32];
        valid = CFStringGetCString((CFStringRef)target, name, sizeof(name), kCFStringEncodingUTF8) &&
                strncmp(name, "N841", 4) == 0;
    }
    if (valid) {
        printf("ECID_RAW:");
        for (int i = 0; i < 8; i++) printf("%02X", bytes[i]);
        puts(" TARGET:N841");
    }
    CFRelease(ecid);
    CFRelease(target);
    return valid ? 0 : 22;
}

static int hash_file(const char *algorithm, const char *path) {
    FILE *file = fopen(path, "rb");
    if (!file) {
        fprintf(stderr, "xr6_tools: open %s: %s\n", path, strerror(errno));
        return 3;
    }
    unsigned char digest[CC_SHA384_DIGEST_LENGTH];
    int use256 = strcmp(algorithm, "sha256") == 0;
    if (!use256 && strcmp(algorithm, "sha384") != 0) {
        fprintf(stderr, "xr6_tools: unsupported hash %s\n", algorithm);
        fclose(file);
        return 2;
    }
    CC_SHA256_CTX sha256;
    CC_SHA512_CTX sha384;
    if (use256) CC_SHA256_Init(&sha256);
    else CC_SHA384_Init(&sha384);
    unsigned char buffer[65536];
    unsigned long long total = 0;
    size_t count;
    while ((count = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        if (use256) CC_SHA256_Update(&sha256, buffer, (CC_LONG)count);
        else CC_SHA384_Update(&sha384, buffer, (CC_LONG)count);
        total += (unsigned long long)count;
    }
    if (ferror(file)) {
        fprintf(stderr, "xr6_tools: read %s: %s\n", path, strerror(errno));
        fclose(file);
        return 4;
    }
    fclose(file);
    if (use256) CC_SHA256_Final(digest, &sha256);
    else CC_SHA384_Final(digest, &sha384);
    size_t length = use256 ? CC_SHA256_DIGEST_LENGTH : CC_SHA384_DIGEST_LENGTH;
    for (size_t i = 0; i < length; i++) printf("%02x", digest[i]);
    printf(" %llu\n", total);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "identity") == 0) return print_identity();
    if (argc == 4 && strcmp(argv[1], "hash") == 0) return hash_file(argv[2], argv[3]);
    fprintf(stderr, "usage: %s identity | %s hash <sha256|sha384> <file>\n", argv[0], argv[0]);
    return 2;
}
