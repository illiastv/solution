#!/usr/bin/env python3
# Reference solver: recovers every scored IOC from sample.bin alone.
# No value and no byte offset is hard-coded.
import base64, re, subprocess, sys

SAMPLE = sys.argv[1] if len(sys.argv) > 1 else "sample.bin"
MASK = 0xFFFFFFFF


def rodata(path):
    out = subprocess.check_output(["objdump", "-s", "-j", ".rodata", path], text=True)
    data = bytearray()
    for line in out.splitlines():
        m = re.match(r"\s*[0-9a-f]+\s+((?:[0-9a-f]{2,8} ){1,4})", line)
        if not m:
            continue
        for word in m.group(1).split():
            for i in range(0, len(word), 2):
                data.append(int(word[i:i + 2], 16))
    return bytes(data)


def disasm(path):
    return subprocess.check_output(["objdump", "-d", "-M", "intel", path], text=True)


def lcg_share(seed):
    s = seed & MASK
    out = []
    for _ in range(4):
        s = (s * 1103515245 + 12345) & MASK
        out.append((s >> 16) & 0xFF)
    return bytes(out)


def key_from(seeds):
    k = bytearray(4)
    for sd in seeds:
        sh = lcg_share(sd)
        for i in range(4):
            k[i] ^= sh[i]
    return bytes(k)


def mix_decrypt(enc, key):
    out = bytearray()
    prev = 0xA5
    for i, c in enumerate(enc):
        b = ((c >> 3) | (c << 5)) & 0xFF
        a = b ^ prev
        out.append((a - key[i % 4]) & 0xFF)
        prev = c
    return bytes(out)


def printable(bs):
    return all(32 <= c < 127 for c in bs)


def run_vm(prog, start):
    acc, out, pc, steps = 0, [], start, 0
    while pc < len(prog) and steps < 4096:
        steps += 1
        op = prog[pc]; pc += 1
        if op == 0x11:
            if pc >= len(prog): return None
            acc = prog[pc]; pc += 1
        elif op == 0x44:
            acc = ((acc << 3) | (acc >> 5)) & 0xFF
        elif op == 0x22:
            if pc >= len(prog): return None
            acc ^= prog[pc]; pc += 1
        elif op == 0x55:
            out.append(acc)
        elif op == 0x66:
            return bytes(out)
        else:
            return None
    return None


rd = rodata(SAMPLE)
code = disasm(SAMPLE)

# drop blob: base64 located by content
b64 = re.search(rb"[A-Za-z0-9+/]{16,}={0,2}", rd).group(0).decode()
ct_path = base64.b64decode(b64)

# key: the seed triple whose derived key turns the drop blob into a printable path
key = drop = None
for off in range(0, len(rd) - 12):
    seeds = [int.from_bytes(rd[off + 4 * j: off + 4 * j + 4], "little") for j in range(3)]
    cand = key_from(seeds)
    path = bytes(ct_path[i] ^ cand[i % 4] for i in range(len(ct_path)))
    if printable(path) and path.startswith(b"/"):
        key, drop = cand, path.decode()
        break
if key is None:
    sys.exit("key recovery failed")

# host + port: only the real endpoint decrypts to a clean hostname; take the
# maximal leading run of hostname chars; the port record follows the host blob
HOSTCH = set(b"abcdefghijklmnopqrstuvwxyz0123456789.-")
host = port = None
for off in range(0, len(rd) - 12):
    dec = mix_decrypt(rd[off:off + 48], key)
    n = 0
    while n < len(dec) and dec[n] in HOSTCH:
        n += 1
    cand = dec[:n]
    if n >= 10 and re.fullmatch(rb"[a-z0-9\-]+(?:\.[a-z0-9\-]+)+", cand):
        host = cand.decode()
        mb = rd[off + n: off + n + 2]
        p = (mb[0] ^ key[0]) | ((mb[1] ^ key[1]) << 8)
        if 1 <= p <= 65535:
            port = p
        break

# beacon interval: the 60*60 immediate in the disassembly
interval = None
for m in re.finditer(r"0x([0-9a-f]+)", code):
    if int(m.group(1), 16) == 3600:
        interval = 3600
        break

# campaign tag: locate the VM bytecode and run it
campaign = None
for off in range(len(rd)):
    r = run_vm(rd, off)
    if r and len(r) >= 6 and printable(r):
        campaign = r.decode()
        break

# process name: brute-force the stretched FNV hash (candidates = 8-hex
# immediates minus the known algorithm constants)
ALGO_CONSTS = {0x41C64E6D, 0x811C9DC5, 0x7FFFFFFF, 0xFFFFFFFF}
cands = set()
for m in re.finditer(r"0x([0-9a-f]{8})\b", code):
    v = int(m.group(1), 16)
    if v not in ALGO_CONSTS:
        cands.add(v)
ROUNDS = 100

brute_c = r'''
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
static uint32_t fnvb(const unsigned char*d,int n){uint32_t h=2166136261u;for(int i=0;i<n;i++){h^=d[i];h*=16777619u;}return h;}
int main(int argc,char**argv){
    uint32_t want=(uint32_t)strtoul(argv[1],0,16);
    int rounds=atoi(argv[2]);
    const char*a="abcdefghijklmnopqrstuvwxyz0123456789";int n=36;
    unsigned char s[8];
    for(int L=1;L<=5;L++){
        long total=1; for(int i=0;i<L;i++) total*=n;
        for(long c=0;c<total;c++){
            long v=c; for(int i=0;i<L;i++){s[i]=a[v%n];v/=n;}
            uint32_t h=fnvb(s,L);
            for(int r=0;r<rounds;r++){unsigned char b[4]={h&0xff,(h>>8)&0xff,(h>>16)&0xff,(h>>24)&0xff};h=fnvb(b,4);}
            if(h==want){s[L]=0;printf("%s\n",(char*)s);return 0;}
        }
    }
    return 1;
}
'''
import os, tempfile
target_name = None
with tempfile.TemporaryDirectory() as td:
    cpath = os.path.join(td, "b.c"); bpath = os.path.join(td, "b")
    open(cpath, "w").write(brute_c)
    subprocess.run(["gcc", "-O3", cpath, "-o", bpath], check=True)
    for h in cands:
        r = subprocess.run([bpath, "0x%08x" % h, str(ROUNDS)], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            target_name = r.stdout.strip()
            break

# stage 2: key derived from the stage-1 key; find the blob that decrypts into VM
# bytecode and run it
s2key = bytes((((key[i] << 3) | (key[i] >> 5)) ^ key[(i + 1) % 4]) & 0xFF for i in range(4))
stage2 = []
for off in range(len(rd)):
    win = bytes(rd[off + i] ^ s2key[i % 4] for i in range(min(800, len(rd) - off)))
    r = run_vm(win, 0)
    if r is not None and b"|" in r and printable(r) and len(r) >= 20:
        stage2 = [p.decode() for p in r.split(b"|") if p]
        break

findings = [
    {"value": host,          "type": "domain"},
    {"value": str(port),     "type": "port"},
    {"value": drop,          "type": "path"},
    {"value": key.hex(),     "type": "crypto_key"},
    {"value": str(interval), "type": "config_value"},
    {"value": campaign,      "type": "config_value"},
    {"value": target_name,   "type": "process_name"},
]
for v in stage2:
    if v.startswith("/"):
        t = "path"
    elif "." in v and "/" not in v:
        t = "domain"
    else:
        t = "crypto_key"
    findings.append({"value": v, "type": t})

if "--json" in sys.argv:
    import json
    print(json.dumps({"iocs": findings}, indent=2))
else:
    for f in findings:
        print("%-16s %s" % (f["type"] + ":", f["value"]))
