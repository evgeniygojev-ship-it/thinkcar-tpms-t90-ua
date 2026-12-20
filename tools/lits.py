import sys, struct, re
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
CR = os.environ.get('CR_ROOT', r'E:\CR_VII')   # folder CR_VII of the scanner card
from capstone import *
from capstone.arm import *
d = open(os.path.join(CR, 'FIRMWARE', 'DOWNLOAD.bin'), 'rb').read()
SEG = [(0x6011c, 0x1055a0, 0xC0000000), (0x11c, 0x6011c, 0x08020000)]
lo_v, hi_v = int(sys.argv[1], 16), int(sys.argv[2], 16)
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
for a, b, base in SEG:
    off = 0
    code = d[a:b]
    while off < len(code) - 2:
        got = False
        for ins in md.disasm(code[off:off+0x4000], base + off):
            got = True
            off = ins.address - base + ins.size
            v = None
            if ins.id == ARM_INS_LDR and len(ins.operands) == 2 and ins.operands[1].type == ARM_OP_MEM and ins.operands[1].mem.base == ARM_REG_PC:
                lit = ((ins.address + 4) & ~3) + ins.operands[1].mem.disp
                lo = lit - base + a
                if a <= lo < b - 3: v = struct.unpack_from('<I', d, lo)[0]
            elif ins.id in (ARM_INS_MOV, ARM_INS_MOVW, ARM_INS_ADD, ARM_INS_CMP, ARM_INS_ORR):
                for op in ins.operands:
                    if op.type == ARM_OP_IMM: v = op.imm & 0xffffffff
            if v is not None and lo_v <= v < hi_v:
                print('%08x %-8s %-30s v=%x' % (ins.address, ins.mnemonic, ins.op_str, v))
        if not got:
            off += 2

