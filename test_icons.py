import struct
from pathlib import Path

def _ico_sizes(path):
    data = Path(path).read_bytes()
    assert data[:4] == b'\x00\x00\x01\x00'
    count = struct.unpack_from('<H', data, 4)[0]
    assert count >= 3
    sizes = []
    off = 6
    for i in range(count):
        w = data[off]; h = data[off+1]
        w = 256 if w == 0 else w
        h = 256 if h == 0 else h
        sizes.append((w, h))
        off += 16
    return sizes, count


def test_icon_assets_exist_and_valid():
    base = Path(__file__).resolve().parent / "assets"
    for name in ("cyberguard.ico", "cyberguard_safe.ico", "cyberguard_warning.ico", "cyberguard_danger.ico"):
        p = base / name
        assert p.is_file(), f"missing {name}"
        sizes, count = _ico_sizes(p)
        assert count >= 6, f"{name} has only {count} sizes"
        assert (16,16) in sizes and (256,256) in sizes


def test_status_tier_mapping():
    # logical mapping check (no GUI)
    mapping = {"safe": "cyberguard_safe.ico", "warning": "cyberguard_warning.ico", "danger": "cyberguard_danger.ico"}
    base = Path(__file__).resolve().parent / "assets"
    for state, fname in mapping.items():
        assert (base / fname).is_file()
