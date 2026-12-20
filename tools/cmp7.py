import sys, struct
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
CR = os.environ.get('CR_ROOT', r'E:\CR_VII')   # folder CR_VII of the scanner card
from capstone import *
from capstone.arm import *
d = open(os.path.join(CR, 'FIRMWARE', 'DOWNLOAD.bin'), 'rb').read()
SEG = [(0x6011c, 0x1055a0, 0xC0000000), (0x11c, 0x6011c, 0x08020000)]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS); md.detail = True
for a, b, base in SEG:
    off = 0; code = d[a:b]; hist = []
    while off < len(code) - 2:
        got = False
        for ins in md.disasm(code[off:off+0x4000], base + off):
            got = True; off = ins.address - base + ins.size
            if ins.id == ARM_INS_LDR and len(ins.operands) == 2 and ins.operands[1].type == ARM_OP_MEM and ins.operands[1].mem.base == ARM_REG_PC:
                lit = ((ins.address + 4) & ~3) + ins.operands[1].mem.disp
                lo = lit - base + a
                v = struct.unpack_from('<I', d, lo)[0] if a <= lo < b - 3 else None
                hist.append((ins.address, v))
            if ins.mnemonic.startswith('cmp') and ins.op_str.endswith('#7'):
                if any(v == 0x2001d827 and ins.address - x <= 8 for x, v in hist[-3:]):
                    print('%08x %s %s' % (ins.address, ins.mnemonic, ins.op_str))
            hist = hist[-3:]
        if not got: off += 2
