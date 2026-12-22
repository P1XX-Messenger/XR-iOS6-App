"""Read device identity and ApNonce from a local IM4M ticket."""
from __future__ import annotations

import hashlib
from pathlib import Path

EXPECTED_CHIP = 0x8020
EXPECTED_BORD = 0x0C


def parse_ticket(data: bytes) -> dict:
    found: dict[str, set[bytes]] = {name: set() for name in ("CHIP", "BORD", "ECID", "BNCH")}

    def children(start: int, end: int, depth: int):
        if depth > 64:
            raise ValueError("IM4M DER nesting is too deep")
        result = []
        offset = start
        while offset < end:
            tag = data[offset]
            offset += 1
            if tag & 0x1F == 0x1F:
                for _ in range(8):
                    if offset >= end:
                        raise ValueError("IM4M DER tag truncated")
                    octet = data[offset]
                    offset += 1
                    if not octet & 0x80:
                        break
                else:
                    raise ValueError("IM4M DER tag is too long")
            if offset >= end:
                raise ValueError("IM4M DER length truncated")
            length = data[offset]
            offset += 1
            if length & 0x80:
                width = length & 0x7F
                if not 1 <= width <= 4 or offset + width > end:
                    raise ValueError("IM4M DER length is invalid")
                length = int.from_bytes(data[offset:offset + width], "big")
                offset += width
            stop = offset + length
            if stop > end:
                raise ValueError("IM4M DER content truncated")
            nested = children(offset, stop, depth + 1) if tag & 0x20 else []
            if tag == 0x30 and len(nested) >= 2 and nested[0][0] == 0x16:
                name = nested[0][1].decode("ascii", errors="ignore")
                if name in found:
                    expected = 0x04 if name == "BNCH" else 0x02
                    if nested[1][0] == expected:
                        found[name].add(nested[1][1])
            result.append((tag, data[offset:stop]))
            offset = stop
        return result

    if not data:
        raise ValueError("Empty IM4M ticket")
    children(0, len(data), 0)
    if any(len(values) != 1 for values in found.values()):
        raise ValueError("IM4M is missing a unique CHIP/BORD/ECID/BNCH field")
    values = {name: next(iter(items)) for name, items in found.items()}
    if len(values["BNCH"]) != 32:
        raise ValueError("IM4M BNCH is not 32 bytes")
    result = {name: int.from_bytes(values[name], "big") for name in ("CHIP", "BORD", "ECID")}
    if (result["CHIP"], result["BORD"]) != (EXPECTED_CHIP, EXPECTED_BORD) or not result["ECID"]:
        raise ValueError("IM4M target is not an iPhone XR A12 device")
    result["apnonce_sha256"] = hashlib.sha256(values["BNCH"]).hexdigest()
    result["ticket_sha256"] = hashlib.sha256(data).hexdigest()
    return result


def inspect_ticket(path: Path) -> dict:
    return parse_ticket(Path(path).read_bytes())
