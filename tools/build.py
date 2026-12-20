"""Build Ukrainian kit v2 from ORIGINAL files (UA_BACKUP + unchanged ZK.bin)."""
import json, os, struct, hashlib, sys
from capstone import *
from capstone.arm import *
sys.stdout.reconfigure(encoding='utf-8')
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
CR = os.environ.get('CR_ROOT', r'E:\CR_VII')   # folder CR_VII of the scanner card
S = HERE
OUT = os.path.join(S, 'out'); os.makedirs(OUT, exist_ok=True)
BK = os.path.join(CR, 'UA_BACKUP', 'FIRMWARE')   # ORIGINAL files
zk = open(os.path.join(CR, 'FIRMWARE', 'ZK.bin'), 'rb').read()
ztr = open(os.path.join(BK, 'ZK_TR.bin'), 'rb').read()
dl = open(os.path.join(BK, 'DOWNLOAD.bin'), 'rb').read()
sha = lambda b: hashlib.sha256(b).hexdigest().upper()
assert sha(dl) == 'F41FD68141630949D83C24C2A3681EBBEC6BC8AFE51978A72FAD7A05957E5001'
assert sha(ztr) == 'F0ADA58D444BF41822354C6A73812C77AE2AD80D75AA8DA0EF2C3D9C54F2EAD4'
V1_TR_SIZE = 373760

# ---------------- strings ----------------
def recs(d, base):
    r = {}
    for k in range(25):
        p = base + 0x14 + 19 * k
        if d[p] != 0xff:
            r[d[p]] = (p, [int.from_bytes(d[p+1+3*i:p+4+3*i], 'big') for i in range(6)])
    return r
def strings(d, base, f):
    a = base + f[0] * 256
    out = []
    for i in range(f[1]):
        s = base + int.from_bytes(d[a+4*i:a+4*i+4], 'big')
        n = int.from_bytes(d[s:s+2], 'big')
        out.append(d[s+2:s+2+n])
    return out
ru = strings(zk, 0x600, recs(zk, 0x600)[7][1])
uk_map = {}
for k in range(5):
    uk_map.update(json.load(open(os.path.join(S, 'translations', 'uk_%d.json' % k), encoding='utf-8')))
uk_map['0'] = 'Українська'
FIX = {
    2814: 'Система  TPMS',  # main-menu tile: 2 spaces force a line break (tile wraps at 12 chars)
    2818: 'Параметри',      # main-menu tile: 'Налаштування' (12) is too wide for the tile
    843: 'Відміна', 904: 'Відміна',   # 'Скасувати' too long for soft keys
    859: 'Ввід', 906: 'Ввід',
    857: 'Вліво', 861: 'Вправо',
}
for k, v in FIX.items():
    uk_map[str(k)] = v
uk = []
for i, b in enumerate(ru):
    uk.append(uk_map[str(i)].encode('iso8859-5') + b'\0' if str(i) in uk_map else b)

tr_recs = recs(ztr, 0)
last_end = max(f[2] for p, f in tr_recs.values())
start_sec = max(last_end + 2, (len(ztr) + 255) // 256)
base_off = start_sec * 256
assert base_off == len(ztr)
count = len(uk)
table = bytearray(); data = bytearray(); pos = base_off + 4 * count
for t in uk:
    table += struct.pack('>I', pos); data += struct.pack('>H', len(t)) + t; pos += 2 + len(t)
block = bytes(table + data)
end_sec = (base_off + len(block) - 1) // 256 + 1
total_len = (end_sec + 2) * 256
if total_len == V1_TR_SIZE:      # size must differ from v1, or the scanner won't re-copy ZK_TR
    total_len += 256
block_padded = block + b'\xff' * (total_len - base_off - len(block))
rec = bytes([1]) + start_sec.to_bytes(3, 'big') + count.to_bytes(3, 'big') + end_sec.to_bytes(3, 'big') + b'\0\0\0' + (end_sec + 1).to_bytes(3, 'big') + b'\0\0\0'
new_tr = bytearray(ztr) + block_padded
assert new_tr[0x14:0x14+19] == b'\xff' * 19
new_tr[0x14:0x14+19] = rec
new_tr[0] = ztr[0] + 1
assert len(new_tr) not in (len(ztr), V1_TR_SIZE)
print('ZK_TR v2 size', len(new_tr))

# ---------------- DOWNLOAD.bin ----------------
SEG = [(0x6011c, 0x1055a0, 0xC0000000), (0x11c, 0x6011c, 0x08020000)]
def a2f(x):
    for a, b, base in SEG:
        if base <= x < base + (b - a): return a + x - base
    raise ValueError(hex(x))
H = lambda *hw: b''.join(struct.pack('<H', h) for h in hw)
def bl(src, dst):
    o = dst - (src + 4); assert -(1 << 24) <= o < (1 << 24) and o % 2 == 0
    o &= 0x1ffffff
    s = (o >> 24) & 1; i1 = (o >> 23) & 1; i2 = (o >> 22) & 1
    j1 = (1 - i1) ^ s; j2 = (1 - i2) ^ s
    return H(0xF000 | (s << 10) | ((o >> 12) & 0x3ff), 0xD000 | (j1 << 13) | (j2 << 11) | ((o >> 1) & 0x7ff))
def ldr_lit(src, rd, lit):
    base = (src + 4) & ~3; imm = lit - base; assert 0 <= imm <= 1020 and imm % 4 == 0
    return H(0x4800 | (rd << 8) | (imm // 4))
def tramp(addr, rd):
    """ldr rd,=LANG; ldrb rd,[rd]; cmp rd,#7; it ne; cmpne rd,#0x11; bx lr; .word LANG  (16 bytes, addr%4==0)"""
    assert addr % 4 == 0
    c = ldr_lit(addr, rd, addr + 12) + H(0x7800 | (rd << 3) | rd, 0x2807 | (rd << 8), 0xBF18, 0x2811 | (rd << 8), 0x4770)
    return c + struct.pack('<I', 0x2001d827)

patches = []   # (addr, new bytes, desc)
# 1. getString rewrite (0xC0014014..0xC001403e, 42 bytes): table lookup + shared trampoline
G = 0xC0014014
g = H(0xb2f6,            # 14 uxtb r6,r6
      0x0030,            # 16 movs r0,r6
      0x380f,            # 18 subs r0,#0xf
      0x2803,            # 1a cmp r0,#3
      0xD815,            # 1c bhi 0xC001404a
      0xA102,            # 1e adr r1,0xC0014028
      0x5C08,            # 20 ldrb r0,[r1,r0]
      0x003d,            # 22 movs r5,r7
      0xE00B,            # 24 b 0xC001403e
      0xBF00)            # 26 nop
g += bytes([0x4d, 0x3a, 0x14, 0x73])          # 28 ZK_TR record offsets for langs 0xF,0x10,0x11,0x12
TR1 = G + len(g); assert TR1 == 0xC001402C
g = g[:-0] if False else g
# trampoline at 0xC001402C is not 4-aligned for its literal: lay out manually
t = ldr_lit(0xC001402C, 0, 0xC0014038) + H(0x7800, 0x2807, 0xBF18, 0x2811, 0x4770) + struct.pack('<I', 0x2001d827) + H(0xBF00)
g += t
assert G + len(g) == 0xC001403e, hex(G + len(g))
patches.append((G, g, 'getString: lang 0x11 -> ZK_TR slot 1; + is-RU-or-UK helper at 0xC001402C'))
# 2. getGlyph: lang 0x11 -> Cyrillic font (as v1)
B = 0x0802f616
imm = 0x0802f83c - (B + 4)
patches.append((B, struct.pack('<HH', 0xF000, 0x8000 | (imm >> 1)), 'getGlyph: lang 0x11 -> Cyrillic font'))
# 3. seg0 helpers in unused 0xFF tail
T0 = 0x0807ad40; T1 = 0x0807ad50
assert dl[a2f(0x0807ad36):a2f(0x0807ad36) + 0x40] == b'\xff' * 0x40
patches.append((T0, tramp(T0, 0), 'seg0 helper (r0): lang in {7,0x11}'))
patches.append((T1, tramp(T1, 1), 'seg0 helper (r1): lang in {7,0x11}'))
# 4. Russian-specific branches that Ukrainian should share
SITES = [
    # degree sign -> 'Deg.C' / 'Deg.F' / 'Deg'
    0xc0013be4, 0xc0013ca4, 0xc0013d5a,
    # text layout tweaks for long (Cyrillic) strings
    0xc002a5ba, 0xc002a952, 0xc002ad40, 0xc002ae0e, 0xc002af20, 0xc002b424, 0xc002ff86,
    0xc0033fcc, 0xc0034172, 0xc0034288, 0xc00343be, 0xc0034464, 0xc00345ce, 0xc0038bea,
    0xc004896a, 0xc0048ccc, 0x0802b56c, 0x080303ec,
]
regions = []
for c in SITES:
    o = a2f(c)
    cmp = struct.unpack_from('<H', dl, o)[0]
    rd = (cmp >> 8) & 7
    assert cmp == 0x2807 | (rd << 8), hex(c)
    assert struct.unpack_from('<H', dl, o - 2)[0] == 0x7800 | (rd << 3) | rd, hex(c)
    h4 = struct.unpack_from('<H', dl, o - 4)[0]
    if h4 >> 8 == 0x48 | rd:                           # narrow ldr
        start = c - 4; lit = (((start + 4) & ~3) + (h4 & 0xff) * 4)
    else:                                               # ldr.w rd,[pc,#imm]
        w1, w2 = struct.unpack_from('<HH', dl, o - 6)
        assert w1 == 0xF8DF and (w2 >> 12) == rd, hex(c)
        start = c - 6; lit = ((start + 4) & ~3) + (w2 & 0xfff)
    assert struct.unpack_from('<I', dl, a2f(lit))[0] == 0x2001d827, hex(c)
    n = c + 2 - start
    if c >= 0xC0000000:
        assert rd == 0; tgt = 0xC001402C
    else:
        tgt = T0 if rd == 0 else T1
    new = bl(start, tgt) + H(0xBF00) * ((n - 4) // 2)
    patches.append((start, new, 'lang7 check @%x -> 7|0x11' % c))
    regions.append((start, start + n))

pdl = bytearray(dl)
for addr, new, desc in patches:
    o = a2f(addr); pdl[o:o + len(new)] = new
# no branch (outside the patches) may land inside a replaced region (except its start)
allreg = regions + [(0xC0014014, 0xC001403e)]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS); md.detail = True
targets = set()
for a, b, base in SEG:
    off = 0; code = bytes(pdl[a:b])
    while off < len(code) - 2:
        got = False
        for ins in md.disasm(code[off:off + 0x4000], base + off):
            got = True; off = ins.address - base + ins.size
            if any(s <= ins.address < e for s, e in allreg): continue
            if ins.group(ARM_GRP_JUMP) or ins.mnemonic.startswith(('b', 'cb')):
                for op in ins.operands:
                    if op.type == ARM_OP_IMM: targets.add(op.imm & 0xffffffff)
        if not got: off += 2
bad = [hex(t) for t in targets for s, e in allreg if s < t < e]
print('branch targets inside patched regions:', bad)
assert not bad
# print disassembly of every patch
for addr, new, desc in patches:
    print('--', desc)
    if desc.startswith('seg0 helper'):
        for ins in md.disasm(bytes(new[:12]), addr): print('   %08x %s %s' % (ins.address, ins.mnemonic, ins.op_str))
        continue
    for ins in md.disasm(bytes(new), addr):
        print('   %08x %s %s' % (ins.address, ins.mnemonic, ins.op_str))
diff = []
i = 0
while i < len(dl):
    if dl[i] != pdl[i]:
        j = i
        while j < len(dl) and (dl[j] != pdl[j] or (j + 1 < len(dl) and dl[j + 1] != pdl[j + 1])): j += 1
        diff.append({'Off': i, 'Old': dl[i:j].hex(), 'New': pdl[i:j].hex()}); i = j
    else: i += 1
open(os.path.join(OUT, 'DOWNLOAD.bin'), 'wb').write(pdl)
open(os.path.join(OUT, 'ZK_TR.bin'), 'wb').write(new_tr)
open(os.path.join(OUT, 'uk_lang.bin'), 'wb').write(block_padded)
json.dump({'dl_patches': diff, 'rec': rec.hex(), 'tr_base': base_off,
           'dl_sha': sha(pdl), 'tr_sha': sha(new_tr), 'uk_sha': sha(block_padded)},
          open(os.path.join(OUT, 'meta.json'), 'w'), indent=1)
print('patch ranges', len(diff), 'bytes changed', sum(len(x['New']) // 2 for x in diff))
print('DL', sha(pdl)); print('TR', sha(new_tr)); print('UK', sha(block_padded))
