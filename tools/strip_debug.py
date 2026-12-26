import os
import sys
import pefile


def strip(path):
    raw = bytearray(open(path, 'rb').read())
    pe = pefile.PE(data=bytes(raw), fast_load=False)
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[6]
    if dd.VirtualAddress and dd.Size:
        off = pe.get_offset_from_rva(dd.VirtualAddress)
        size = dd.Size
        # Zero each CodeView payload referenced by a debug directory entry before the directory itself.
        for i in range(0, size, 28):
            if i + 28 > size:
                break
            _type, data_size, data_rva, data_ptr = (
                int.from_bytes(raw[off + i + 12:off + i + 16], 'little'),
                int.from_bytes(raw[off + i + 16:off + i + 20], 'little'),
                int.from_bytes(raw[off + i + 20:off + i + 24], 'little'),
                int.from_bytes(raw[off + i + 24:off + i + 28], 'little'),
            )
            if data_size and data_ptr and data_ptr + data_size <= len(raw):
                raw[data_ptr:data_ptr + data_size] = b'\x00' * data_size
        raw[off:off + size] = b'\x00' * size
    pe = pefile.PE(data=bytes(raw), fast_load=False)
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[6]
    dd.VirtualAddress = 0
    dd.Size = 0
    pe.OPTIONAL_HEADER.CheckSum = 0
    out = bytearray(pe.write())
    pe2 = pefile.PE(data=bytes(out), fast_load=False)
    pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
    out = bytearray(pe2.write())
    tmp = path + '.strip'
    with open(tmp, 'wb') as f:
        f.write(out)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    chk = pefile.PE(data=bytes(out), fast_load=False)
    assert chk.OPTIONAL_HEADER.DATA_DIRECTORY[6].VirtualAddress == 0
    assert b'RSDS' not in out and b'PDB' not in out
    print('%s debug stripped checksum=0x%08X' % (path, chk.OPTIONAL_HEADER.CheckSum))


if __name__ == '__main__':
    for p in sys.argv[1:]:
        strip(p)
