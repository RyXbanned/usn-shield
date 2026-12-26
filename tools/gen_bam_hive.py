# language: Python 3.12, file: gen_bam_hive.py
# Builds a minimal but structurally valid regf hive containing
#   Select\Current = 1
#   ControlSet001\Services\bam\State\UserSettings\S-1-5-21-1234567890-1001
# with four values: two ordinary policy-matching BAM entries, one inline kept entry, and one
# big-data (>16344 bytes, db) entry whose name matches the policy. Used by host tests for
# usn_hive_scrub.h and cross-checked against bam_hive_scrub.py.
#
# Usage: python gen_bam_hive.py <out hive>
import struct
import sys

HBIN_HDR = 0x20
NIL = 0xFFFFFFFF


class Builder:
    def __init__(self):
        self.cells = bytearray()  # cell area after the 0x20-byte hbin header

    def alloc(self, payload: bytes, align: int = 8) -> int:
        # Cell headers (size) are 4 bytes; offsets are relative to the hbin start and must be
        # 8-byte aligned.
        while (len(self.cells) + HBIN_HDR) % align != 0:
            self.cells += b"\x00"
        size = (4 + len(payload) + 7) & ~7
        if size < 8:
            size = 8
        off = HBIN_HDR + len(self.cells)
        self.cells += struct.pack("<i", -size)
        self.cells += payload
        self.cells += b"\x00" * (size - 4 - len(payload))
        return off

    def nk(self, name: str, subkey_count=0, subkey_list=NIL, value_count=0, value_list=NIL) -> int:
        nm = name.encode("ascii")
        body = bytearray(0x4C)
        body[0:2] = b"nk"
        struct.pack_into("<H", body, 2, 0x20)  # flags: ASCII/latin-1 name
        struct.pack_into("<I", body, 0x14, subkey_count)
        struct.pack_into("<I", body, 0x1C, subkey_list)
        struct.pack_into("<I", body, 0x24, value_count)
        struct.pack_into("<I", body, 0x28, value_list)
        struct.pack_into("<H", body, 0x48, len(nm))
        return self.alloc(bytes(body) + nm)

    def lf(self, subkeys) -> int:
        body = bytearray(4 + 8 * len(subkeys))
        body[0:2] = b"lf"
        struct.pack_into("<H", body, 2, len(subkeys))
        for i, (off, name) in enumerate(subkeys):
            struct.pack_into("<I", body, 4 + 8 * i, off)
            nm = name.encode("ascii")[:4]
            body[8 + 8 * i:8 + 8 * i + 4] = nm.ljust(4, b"\x00")
        return self.alloc(bytes(body))

    def vk(self, name: str, data: bytes, dtype: int, inline=False, db_off=None) -> int:
        nm = name.encode("ascii")
        if inline:
            dsize = 0x80000000 | len(data)
            doff = struct.unpack("<I", data.ljust(4, b"\x00")[:4])[0]
        elif db_off is not None:
            dsize = len(data)
            doff = db_off
        else:
            dsize = len(data)
            doff = self.alloc(data) if data else NIL
        body = bytearray(0x14)
        body[0:2] = b"vk"
        struct.pack_into("<H", body, 2, len(nm))
        struct.pack_into("<I", body, 4, dsize)
        struct.pack_into("<I", body, 8, doff)
        struct.pack_into("<I", body, 0x0C, dtype)
        struct.pack_into("<H", body, 0x10, 0x0001)  # ASCII value name
        return self.alloc(bytes(body) + nm)

    def value_list(self, vks) -> int:
        return self.alloc(b"".join(struct.pack("<I", v) for v in vks))

    def big_data(self, data: bytes) -> int:
        assert len(data) > 16344
        segs = []
        for i in range(0, len(data), 16344):
            segs.append(self.alloc(data[i:i + 16344]))
        lst = self.alloc(b"".join(struct.pack("<I", s) for s in segs))
        body = bytearray(8)
        body[0:2] = b"db"
        struct.pack_into("<H", body, 2, len(segs))
        struct.pack_into("<I", body, 4, lst)
        return self.alloc(bytes(body))

    def build(self, root_off: int) -> bytes:
        hbin = bytearray()
        hbin += b"hbin"
        hbin += struct.pack("<I", 0)  # offset of this hbin from the first hbin
        hbin += struct.pack("<I", 0)  # size, patched below
        hbin += b"\x00" * 0x14
        hbin += self.cells
        rem = (-len(hbin)) % 0x1000
        if rem != 0 and rem < 8:
            # Extend by 0x1000 so the trailing free cell is at least 8 bytes.
            rem += 0x1000
        if rem != 0:
            pad = bytearray(rem)
            struct.pack_into("<i", pad, 0, rem)
            hbin += pad
        struct.pack_into("<I", hbin, 8, len(hbin))
        base = bytearray(0x1000)
        base[0:4] = b"regf"
        struct.pack_into("<I", base, 4, 1)   # seq1
        struct.pack_into("<I", base, 8, 1)   # seq2
        struct.pack_into("<I", base, 0x14, 1)
        struct.pack_into("<I", base, 0x18, 5)
        struct.pack_into("<I", base, 0x1C, 1)
        struct.pack_into("<I", base, 0x20, 1)
        struct.pack_into("<I", base, 0x24, root_off)
        struct.pack_into("<I", base, 0x28, len(hbin))
        struct.pack_into("<I", base, 0x2C, 1)
        data = bytearray(bytes(base) + bytes(hbin))
        x = 0
        for off in range(0, 0x1FC, 4):
            x ^= struct.unpack_from("<I", data, off)[0]
        if x == 0:
            x = 0xFFFFFFFF
        elif x == 0xFFFFFFFF:
            x = 0xFFFFFFFE
        struct.pack_into("<I", data, 0x1FC, x)
        return bytes(data)


def build() -> bytes:
    b = Builder()
    filler = (b"ABCD" * 10000)  # 40000 bytes -> 3 db segments
    big = b.big_data(filler)
    v1 = b.vk("\\Device\\HarddiskVolume3\\Games\\Free Fire\\Phantom.exe",
              struct.pack("<Q", 132000000000000000), 11)
    v2 = b.vk("\\Device\\HarddiskVolume3\\Tools\\ReShade64.dll", b"x" * 40000, 3, db_off=big)
    v3 = b.vk("\\Device\\HarddiskVolume3\\Windows\\System32\\notepad.exe",
              struct.pack("<Q", 132000000000000003), 11)
    v4 = b.vk("\\Device\\HarddiskVolume3\\Games\\Free Fire\\phantom.pdb", struct.pack("<I", 7), 4, inline=True)
    vlist = b.value_list([v1, v2, v3, v4])
    sid = b.nk("S-1-5-21-1234567890-1001", value_count=4, value_list=vlist)
    sidlist = b.lf([(sid, "S-1-")])
    usersettings = b.nk("UserSettings", subkey_count=1, subkey_list=sidlist)
    uslist = b.lf([(usersettings, "User")])
    state = b.nk("State", subkey_count=1, subkey_list=uslist)
    statelist = b.lf([(state, "Stat")])
    bam = b.nk("bam", subkey_count=1, subkey_list=statelist)
    bamlist = b.lf([(bam, "bam")])
    services = b.nk("Services", subkey_count=1, subkey_list=bamlist)
    servlist = b.lf([(services, "Serv")])
    cs001 = b.nk("ControlSet001", subkey_count=1, subkey_list=servlist)
    cslist = b.lf([(cs001, "Cont")])
    cur = b.vk("Current", struct.pack("<I", 1), 4, inline=True)
    sellist = b.value_list([cur])
    select = b.nk("Select", value_count=1, value_list=sellist)
    rootlist = b.lf([(select, "Sele"), (cs001, "Cont")])
    root = b.nk("CMI-CreateHive{Test}", subkey_count=2, subkey_list=rootlist)
    return b.build(root)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "bam_test_hive.dat"
    data = build()
    with open(out, "wb") as f:
        f.write(data)
    print(f"wrote {out} ({len(data)} bytes)")
