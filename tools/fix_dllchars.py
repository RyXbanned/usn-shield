import sys, os, time, pefile

for path in sys.argv[1:]:
    with open(path, 'rb') as f:
        raw = f.read()
    pe = pefile.PE(data=raw)
    oh = pe.OPTIONAL_HEADER
    old = oh.DllCharacteristics
    # Clear TERMINAL_SERVER_AWARE (0x8000); force IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY (0x80)
    # so the loader sets the signed-image flag required by ObRegisterCallbacks and notify-Ex.
    oh.DllCharacteristics = (old & ~0x8000) | 0x80
    sec = oh.DATA_DIRECTORY[4]
    sec.VirtualAddress = 0
    sec.Size = 0
    oh.CheckSum = 0
    data = pe.write()
    pe2 = pefile.PE(data=data)
    pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
    new_path = path + '.new'
    with open(new_path, 'wb') as f:
        f.write(pe2.write())
        f.flush()
        os.fsync(f.fileno())
    last = None
    for _ in range(10):
        try:
            os.replace(new_path, path)
            last = None
            break
        except PermissionError as e:
            last = e
            time.sleep(0.2)
    if last is not None:
        raise last
    print('%s dllchars %#x -> %#x' % (path, old, pe2.OPTIONAL_HEADER.DllCharacteristics))
