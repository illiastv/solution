
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <sys/ptrace.h>

struct endpoint {
    const unsigned char *host;
    int                  host_len;
    const unsigned char *port;
    const uint32_t      *seeds;
    int                  seed_n;
};

static const unsigned char host_a[] = {
    0x32, 0xa7, 0x24, 0x5c, 0x7d, 0x35, 0xb0, 0xaa, 0x38, 0x7f, 0xd2, 0xa1,
    0x02, 0xa6, 0xe5, 0xaa, 0x7a, 0x05, 0x98, 0xbb, 0x5a, 0xa4, 0xf5
};
static const unsigned char port_a[]  = { 0x3b, 0x63 };
static const uint32_t      seeds_a[] = { 0x12345678u, 0x9abcdef0u, 0x0f1e2d3cu };

static const unsigned char host_b[] = {
    0xd9, 0x03, 0x4a, 0x75, 0x26, 0x44, 0x48, 0x9a, 0x81, 0x79, 0x61, 0x4a,
    0xe7, 0x8c, 0xc6, 0x4f, 0x27, 0x5c, 0x9a, 0x0c, 0xcd, 0x3b, 0xab, 0x6c,
    0x2e, 0x04
};
static const unsigned char port_b[]  = { 0x61, 0x58 };
static const uint32_t      seeds_b[] = { 0xcafebabeu, 0x0badf00du, 0xdeadc0deu, 0x8badf00du };

static const struct endpoint cfg[2] = {
    { host_a, 23, port_a, seeds_a, 3 },
    { host_b, 26, port_b, seeds_b, 4 },
};

static const char     drop_blob[] = "rxbY8q9M1uPjCtCtrhHM8eQ=";

static const unsigned char vm_prog[] = {
    0x11, 0x0d, 0x44, 0x22, 0x2b, 0x55, 0x11, 0x30, 0x44, 0x22, 0xc0, 0x55,
    0x11, 0x2b, 0x44, 0x22, 0x14, 0x55, 0x11, 0xd2, 0x44, 0x22, 0xc6, 0x55,
    0x11, 0xdc, 0x44, 0x22, 0xcb, 0x55, 0x11, 0xe7, 0x44, 0x22, 0x0d, 0x55,
    0x11, 0xfb, 0x44, 0x22, 0xef, 0x55, 0x11, 0x9e, 0x44, 0x22, 0xc6, 0x55,
    0x11, 0x9e, 0x44, 0x22, 0xc2, 0x55, 0x11, 0xf2, 0x44, 0x22, 0xba, 0x55,
    0x11, 0xb8, 0x44, 0x22, 0xf5, 0x55, 0x11, 0x21, 0x44, 0x22, 0x3e, 0x55,
    0x66
};

static const unsigned char stage2_blob[] = {
    0x77, 0xf7, 0x6b, 0xb6, 0x9f, 0xf3, 0x3e, 0x4e, 0x22, 0x84, 0x80, 0xc1, 0x77, 0x24, 0x6b, 0xb6,
    0x1c, 0xf3, 0x3e, 0x7a, 0x22, 0x84, 0x3b, 0xc1, 0x77, 0x9c, 0x6b, 0xb6, 0x9a, 0xf3, 0x3e, 0xde,
    0x22, 0x84, 0x1b, 0xc1, 0x77, 0xa7, 0x6b, 0xb6, 0x0f, 0xf3, 0x3e, 0xd7, 0x22, 0x84, 0x59, 0xc1,
    0x77, 0x65, 0x6b, 0xb6, 0x14, 0xf3, 0x3e, 0x92, 0x22, 0x84, 0x7d, 0xc1, 0x77, 0x8e, 0x6b, 0xb6,
    0x46, 0xf3, 0x3e, 0x28, 0x22, 0x84, 0xa9, 0xc1, 0x77, 0x3e, 0x6b, 0xb6, 0xc9, 0xf3, 0x3e, 0x61,
    0x22, 0x84, 0xae, 0xc1, 0x77, 0x7f, 0x6b, 0xb6, 0xcd, 0xf3, 0x3e, 0xc2, 0x22, 0x84, 0xe5, 0xc1,
    0x77, 0xe4, 0x6b, 0xb6, 0x15, 0xf3, 0x3e, 0x8c, 0x22, 0x84, 0x82, 0xc1, 0x77, 0xae, 0x6b, 0xb6,
    0x56, 0xf3, 0x3e, 0x3b, 0x22, 0x84, 0x3e, 0xc1, 0x77, 0x6f, 0x6b, 0xb6, 0x4d, 0xf3, 0x3e, 0x05,
    0x22, 0x84, 0xdf, 0xc1, 0x77, 0xe0, 0x6b, 0xb6, 0x7b, 0xf3, 0x3e, 0x0e, 0x22, 0x84, 0x8d, 0xc1,
    0x77, 0xae, 0x6b, 0xb6, 0x47, 0xf3, 0x3e, 0x38, 0x22, 0x84, 0x38, 0xc1, 0x77, 0x02, 0x6b, 0xb6,
    0x6c, 0xf3, 0x3e, 0x4b, 0x22, 0x84, 0xa3, 0xc1, 0x77, 0xae, 0x6b, 0xb6, 0x53, 0xf3, 0x3e, 0x9a,
    0x22, 0x84, 0x31, 0xc1, 0x77, 0x0b, 0x6b, 0xb6, 0x24, 0xf3, 0x3e, 0xb5, 0x22, 0x84, 0x08, 0xc1,
    0x77, 0xe8, 0x6b, 0xb6, 0x67, 0xf3, 0x3e, 0x83, 0x22, 0x84, 0xee, 0xc1, 0x77, 0xe9, 0x6b, 0xb6,
    0x6f, 0xf3, 0x3e, 0xc8, 0x22, 0x84, 0xa9, 0xc1, 0x77, 0x85, 0x6b, 0xb6, 0x51, 0xf3, 0x3e, 0x21,
    0x22, 0x84, 0xee, 0xc1, 0x77, 0xbf, 0x6b, 0xb6, 0xc1, 0xf3, 0x3e, 0x50, 0x22, 0x84, 0x6a, 0xc1,
    0x77, 0xfe, 0x6b, 0xb6, 0xcf, 0xf3, 0x3e, 0x96, 0x22, 0x84, 0x43, 0xc1, 0x77, 0xf0, 0x6b, 0xb6,
    0xa0, 0xf3, 0x3e, 0x60, 0x22, 0x84, 0xe7, 0xc1, 0x77, 0xc7, 0x6b, 0xb6, 0x06, 0xf3, 0x3e, 0x53,
    0x22, 0x84, 0x4e, 0xc1, 0x77, 0xc6, 0x6b, 0xb6, 0x5c, 0xf3, 0x3e, 0x7c, 0x22, 0x84, 0x0e, 0xc1,
    0x77, 0x2f, 0x6b, 0xb6, 0x19, 0xf3, 0x3e, 0xbe, 0x22, 0x84, 0x1d, 0xc1, 0x77, 0x60, 0x6b, 0xb6,
    0x31, 0xf3, 0x3e, 0x7b, 0x22, 0x84, 0x62, 0xc1, 0x77, 0x51, 0x6b, 0xb6, 0xe8, 0xf3, 0x3e, 0x63,
    0x22, 0x84, 0xa8, 0xc1, 0x00
};

static const uint32_t watch_tag = 0xa5fa5be9u;
#define HASH_ROUNDS 100

static unsigned mix_xor(unsigned a, unsigned b) { return (a | b) - (a & b); }
static unsigned mix_sub(unsigned a, unsigned b) { return (a ^ b) - 2u * ((~a) & b); }

static void expand(uint32_t seed, unsigned char out[4])
{
    uint32_t s = seed;
    for (int i = 0; i < 4; i++) {
        s = s * 1103515245u + 12345u;
        out[i] = (unsigned char)((s >> 16) & 0xff);
    }
}

struct keyjob {
    const uint32_t *seeds;
    unsigned char  *key;
    pthread_mutex_t *lock;
    pthread_barrier_t *gate;
    int idx;
};

static void *fold_share(void *p)
{
    struct keyjob *j = p;
    unsigned char share[4];
    expand(j->seeds[j->idx], share);
    pthread_mutex_lock(j->lock);
    for (int i = 0; i < 4; i++)
        j->key[i] ^= share[i];
    pthread_mutex_unlock(j->lock);
    pthread_barrier_wait(j->gate);
    return NULL;
}

static void resolve_key(const uint32_t *seeds, int n, unsigned char key[4])
{
    memset(key, 0, 4);
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_barrier_t gate;
    pthread_barrier_init(&gate, NULL, n);

    pthread_t th[8];
    struct keyjob jobs[8];
    for (int i = 0; i < n; i++) {
        jobs[i] = (struct keyjob){ seeds, key, &lock, &gate, i };
        pthread_create(&th[i], NULL, fold_share, &jobs[i]);
    }
    for (int i = 0; i < n; i++)
        pthread_join(th[i], NULL);
    pthread_barrier_destroy(&gate);
}

static unsigned char ror3(unsigned char b) { return (unsigned char)((b >> 3) | (b << 5)); }

static void unwrap_host(const unsigned char *in, int n, const unsigned char *key, char *out)
{
    unsigned prev = 0xA5;
    for (int i = 0; i < n; i++) {
        unsigned c = in[i];
        unsigned a = mix_xor(ror3((unsigned char)c), prev);
        out[i] = (char)(mix_sub(a, key[i & 3]) & 0xff);
        prev = c;
    }
    out[n] = 0;
}

static int unwrap_port(const unsigned char *m, const unsigned char *key)
{
    unsigned lo = mix_xor(m[0], key[0]);
    unsigned hi = mix_xor(m[1], key[1]);
    return (int)(lo | (hi << 8));
}

static int b64byte(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int unwrap_path(const char *b64, const unsigned char *key, char *out)
{
    int acc = 0, bits = 0, n = 0;
    for (const char *p = b64; *p && *p != '='; p++) {
        int v = b64byte(*p);
        if (v < 0) continue;
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[n] = (char)((acc >> bits) & 0xff) ^ key[n & 3];
            n++;
        }
    }
    out[n] = 0;
    return n;
}

static uint32_t fnv1a_bytes(const unsigned char *d, int n)
{
    uint32_t h = 2166136261u;
    for (int i = 0; i < n; i++) {
        h ^= d[i];
        h *= 16777619u;
    }
    return h;
}

static uint32_t fnv_stretch(const char *s)
{
    uint32_t h = fnv1a_bytes((const unsigned char *)s, (int)strlen(s));
    for (int r = 0; r < HASH_ROUNDS; r++) {
        unsigned char b[4] = { h & 0xff, (h >> 8) & 0xff, (h >> 16) & 0xff, (h >> 24) & 0xff };
        h = fnv1a_bytes(b, 4);
    }
    return h;
}

static int run_vm(const unsigned char *prog, char *out)
{
    unsigned char acc = 0;
    int n = 0, pc = 0;
    for (;;) {
        unsigned char op = prog[pc++];
        if (op == 0x11)      acc = prog[pc++];
        else if (op == 0x44) acc = (unsigned char)((acc << 3) | (acc >> 5));
        else if (op == 0x22) acc ^= prog[pc++];
        else if (op == 0x55) out[n++] = (char)acc;
        else                 break;
    }
    out[n] = 0;
    return n;
}

static int active_index(void)
{
    uintptr_t x = (uintptr_t)&active_index;
    if ((((x * (x + 1)) & 1u)) == 0u)
        return 0;
    return 1;
}

static void check_in(const char *host, int port)
{
    volatile long s = 0;
    for (const char *p = host; *p; p++) s += (unsigned char)*p;
    s += port;
    if (s == 0x7fffffffL) puts("ok");
}

static void lay_marker(const char *path)
{
    volatile long s = 0;
    for (const char *p = path; *p; p++) s ^= (unsigned char)*p;
    if (s == 0x7fffffffL) puts("ok");
}

static void scan_for_target(const char *name)
{
    if (fnv_stretch(name) == watch_tag) puts("hit");
}

int main(void)
{
    long traced = ptrace(PTRACE_TRACEME, 0, 0, 0);

    const struct endpoint *ep = &cfg[active_index()];

    unsigned char key[4];
    resolve_key(ep->seeds, ep->seed_n, key);
    if (traced == -1) {
        key[0] ^= 0xff;
        key[1] ^= 0xff;
    }

    {
        char host[64];
        unwrap_host(ep->host, ep->host_len, key, host);
        int port = unwrap_port(ep->port, key);
        check_in(host, port);
        memset(host, 0, sizeof(host));
    }

    {
        char path[64];
        unwrap_path(drop_blob, key, path);
        lay_marker(path);
        memset(path, 0, sizeof(path));
    }

    {
        char tag[32];
        run_vm(vm_prog, tag);
        check_in(tag, 0);
        memset(tag, 0, sizeof(tag));
    }

    {
        unsigned char s2key[4];
        for (int i = 0; i < 4; i++)
            s2key[i] = (unsigned char)(((key[i] << 3) | (key[i] >> 5)) ^ key[(i + 1) & 3]);

        int bn = (int)sizeof(stage2_blob);
        unsigned char bc[sizeof(stage2_blob)];
        for (int i = 0; i < bn; i++) bc[i] = stage2_blob[i] ^ s2key[i & 3];

        char blob[128];
        run_vm(bc, blob);

        char *start = blob;
        for (char *c = blob; ; c++) {
            if (*c == '|' || *c == 0) {
                char saved = *c;
                *c = 0;
                if (c != start) check_in(start, 0);
                if (saved == 0) break;
                start = c + 1;
            }
        }
        memset(blob, 0, sizeof(blob));
        memset(bc, 0, sizeof(bc));
        memset(s2key, 0, 4);
    }

    scan_for_target("systemd");

    volatile int beacon_interval = 60 * 60;
    (void)beacon_interval;

    memset(key, 0, 4);
    puts("service initialized");
    return 0;
}
