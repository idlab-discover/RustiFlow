// Compile to native device code on the build host so the capture machine
// needs only the matching GPU architecture and an NVIDIA driver.
#include <nvrtc.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(call) do { \
    nvrtcResult rc = (call); \
    if (rc != NVRTC_SUCCESS) { \
        fprintf(stderr, "%s: %s\n", #call, nvrtcGetErrorString(rc)); \
        return 1; \
    } \
} while (0)

int main(int argc, char **argv) {
    if (argc != 4) return 1;
    FILE *source = fopen("ordered.cu", "rb");
    if (!source || fseek(source, 0, SEEK_END)) return 1;
    long bytes = ftell(source);
    if (bytes <= 0 || fseek(source, 0, SEEK_SET)) return 1;
    char *code = calloc(bytes + 1, 1);
    if (!code || fread(code, 1, bytes, source) != (size_t)bytes || fclose(source)) return 1;
    int major, minor;
    CHECK(nvrtcVersion(&major, &minor));
    fprintf(stderr, "NVRTC %d.%d %s\n", major, minor, argv[1]);
    const char *args[] = {argv[1], argv[3], "-I.", "--std=c++17", "--fmad=false"};
    nvrtcProgram program;
    CHECK(nvrtcCreateProgram(&program, code, "ordered.cu", 0, NULL, NULL));
    nvrtcResult result = nvrtcCompileProgram(program, sizeof(args) / sizeof(*args), args);
    if (result != NVRTC_SUCCESS) {
        size_t length;
        CHECK(nvrtcGetProgramLogSize(program, &length));
        char *log = malloc(length);
        if (!log) return 1;
        CHECK(nvrtcGetProgramLog(program, log));
        fprintf(stderr, "%s\n", log);
        return 1;
    }
    size_t size;
    CHECK(nvrtcGetCUBINSize(program, &size));
    char *cubin = malloc(size);
    if (!size || !cubin) return 1;
    CHECK(nvrtcGetCUBIN(program, cubin));
    FILE *out = fopen(argv[2], "wb");
    if (!out || fwrite(cubin, 1, size, out) != size || fclose(out)) return 1;
    CHECK(nvrtcDestroyProgram(&program));
    free(cubin);
    free(code);
}
