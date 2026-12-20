import sys, os
REC, KEY = 50, 0x61
def keyb(i): return ((KEY * (REC * 8) + i * i) ^ KEY) & 0xff
def p2r(j):
    if j < 16: return j
    s, k = divmod(j, 16)
    assert 1 <= s <= 6
    return 18 * s + k
def patch(data):
    raw = bytearray(data[REC*128:REC*128+128])
    dec = bytearray(x ^ keyb(i) for i, x in enumerate(raw))
    plain = bytes(dec[p2r(j)] for j in range(96))
    n = plain[0]
    line = plain[2:2+n].decode('ascii')
    assert line.startswith('DEVICE_LANGUAGE_SUPPORT='), line
    items = line.split('=')[1].strip(';').split(';')
    cnt, langs = int(items[0]), items[1:]
    assert cnt == len(langs)
    if '17' in langs: return None, line
    langs.append('17')
    new = 'DEVICE_LANGUAGE_SUPPORT=%02d;' % len(langs) + ''.join(x + ';' for x in langs)
    nb = bytes([len(new), 0]) + new.encode() + b'\0'
    assert len(nb) <= 96
    for j, b in enumerate(nb):
        dec[p2r(j)] = b
    out = bytearray(data)
    out[REC*128:REC*128+128] = bytes(x ^ keyb(i) for i, x in enumerate(dec))
    return bytes(out), new
if __name__ == '__main__':
    src = sys.argv[1]
    d = open(src, 'rb').read()
    out, line = patch(d)
    print(line)
    if out:
        open(sys.argv[2], 'wb').write(out)
        diff = [i for i in range(len(d)) if d[i] != out[i]]
        print('changed bytes', len(diff), hex(min(diff)), hex(max(diff)))
        out2, line2 = patch(out)
        print('re-read:', line2, '(already has 17:', out2 is None, ')')
