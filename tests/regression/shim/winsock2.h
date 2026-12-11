/*
 * TEST-ONLY Winsock compatibility shim for Linux.
 * Lets the unmodified Windows source (src/main.c) compile and run on Linux
 * so original and refactored versions can be compared byte-for-byte.
 * Not part of the delivered program.
 */
#ifndef SHIM_WINSOCK2_H
#define SHIM_WINSOCK2_H

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef int SOCKET;
typedef unsigned long DWORD;
typedef struct { int unused; } WSADATA;

#define INVALID_SOCKET (-1)
#define SOCKET_ERROR (-1)
#define MAKEWORD(a, b) ((unsigned short)(((a) & 0xff) | (((b) & 0xff) << 8)))

static inline int WSAStartup(unsigned short v, WSADATA *d) { (void)v; (void)d; return 0; }
static inline int WSACleanup(void) { return 0; }
static inline int WSAGetLastError(void) { return errno; }
static inline int closesocket(SOCKET s) { return close(s); }

/* Windows takes SO_RCVTIMEO as a DWORD in milliseconds; Linux wants a timeval. */
static inline int shim_setsockopt(int s, int level, int opt, const void *v, socklen_t len)
{
    if (level == SOL_SOCKET && opt == SO_RCVTIMEO && len == sizeof(DWORD))
    {
        DWORD ms = *(const DWORD *)v;
        struct timeval tv;
        tv.tv_sec = (time_t)(ms / 1000);
        tv.tv_usec = (suseconds_t)((ms % 1000) * 1000);
        return setsockopt(s, level, opt, &tv, sizeof(tv));
    }
    return setsockopt(s, level, opt, v, len);
}
#define setsockopt shim_setsockopt
#define recvfrom(s, b, l, f, a, al) recvfrom((s), (b), (l), (f), (a), (socklen_t *)(al))

/* Virtual clock: if SHIM_CLOCK_FILE is set, time() returns the integer in that file. */
static inline time_t shim_time(time_t *out)
{
    time_t now;
    const char *path = getenv("SHIM_CLOCK_FILE");
    long long value = 0;
    FILE *f = path ? fopen(path, "r") : NULL;

    if (f && fscanf(f, "%lld", &value) == 1)
        now = (time_t)value;
    else
        now = (time)(NULL);

    if (f)
        fclose(f);
    if (out)
        *out = now;
    return now;
}
#define time(t) shim_time(t)

#endif
