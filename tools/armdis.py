import sys, struct, re
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
CR = os.environ.get('CR_ROOT', r'E:\CR_VII')   # folder CR_VII of the scanner card
from capstone import *
from capstone.arm import *
sys.stdout.reconfigure(encoding='utf-8')
d = open(os.path.join(CR, 'FIRMWARE', 'DOWNLOAD.bin'), 'rb').read()
SEG = [(0x6011c, 0x1055a0, 0xC0000000), (0x11c, 0x6011c, 0x08020000)]
def f2a(o):
    for a, b, base in SEG:
        if a <= o < b: return base + o - a
def a2f(x):
    for a, b, base in SEG:
        if base <= x < base + (b - a): return a + x - base
def cstr(x):
    o = a2f(x)
    if o is None: return None
    e = d.find(b'\0', o, o + 80)
    s = d[o:e]
    if e > o + 1 and all(32 <= c < 127 or c >= 0xa0 for c in s): return s.decode('latin-1')
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
start = int(sys.argv[1], 16); end = int(sys.argv[2], 16)
o = a2f(start)
code = d[o:o + (end - start)]
for ins in md.disasm(code, start):
    extra = ''
    if ins.id in (ARM_INS_LDR,) and len(ins.operands) == 2 and ins.operands[1].type == ARM_OP_MEM and ins.operands[1].mem.base == ARM_REG_PC:
        lit = ((ins.address + 4) & ~3) + ins.operands[1].mem.disp
        lo = a2f(lit)
        if lo is not None:
            v = struct.unpack_from('<I', d, lo)[0]
            s = cstr(v)
            extra = ' ; =0x%08x %s' % (v, repr(s) if s else '')
    if ins.mnemonic.startswith('adr'):
        try:
            v = ((ins.address + 4) & ~3) + ins.operands[1].imm
            s = cstr(v); extra = ' ; %s' % repr(s) if s else ''
        except Exception: pass
    print('%08x: %-10s %s%s' % (ins.address, ins.mnemonic, ins.op_str, extra))

