"""Minimal, dependency-free Modbus/TCP framing (Modbus Messaging on TCP/IP Implementation Guide V1.0b).

MBAP header = transaction id (2) | protocol id (2, =0) | length (2, = unit id + PDU bytes) | unit id (1)
ADU         = MBAP header | PDU,   PDU = function code (1) | data
"""
import struct

READ_FCS = (1, 2, 3, 4)
WRITE_FCS = (5, 6, 15, 16, 21, 22, 23)      # FC23 contains a write; FC21 = write file record
MAX_PDU = 253
MAX_QTY = {1: 2000, 2: 2000, 3: 125, 4: 125}   # per Modbus Application Protocol V1.1b3

FC_NAMES = {1: "ReadCoils", 2: "ReadDiscreteInputs", 3: "ReadHoldingRegisters", 4: "ReadInputRegisters",
            5: "WriteSingleCoil", 6: "WriteSingleRegister", 8: "Diagnostics", 15: "WriteMultipleCoils",
            16: "WriteMultipleRegisters", 22: "MaskWriteRegister", 23: "ReadWriteMultipleRegisters",
            43: "EncapsulatedInterface"}


def adu(tid, unit, pdu, pid=0, length=None):
    if length is None:
        length = len(pdu) + 1
    return struct.pack(">HHHB", tid & 0xFFFF, pid, length, unit) + pdu


def parse_header(b):
    """-> (tid, pid, length, unit); b must hold >= 7 bytes."""
    return struct.unpack(">HHHB", b[:7])


# ---- request PDUs -----------------------------------------------------------------
def pdu_read(fc, addr, qty):
    return struct.pack(">BHH", fc, addr, qty)

def pdu_write_single(fc, addr, value):          # FC5 (value 0xFF00/0x0000) or FC6
    return struct.pack(">BHH", fc, addr, value)

def pdu_write_multi_regs(addr, values):          # FC16
    return struct.pack(">BHHB", 16, addr, len(values), 2 * len(values)) + b"".join(struct.pack(">H", v) for v in values)

def pdu_write_multi_coils(addr, bits):           # FC15
    nbytes = (len(bits) + 7) // 8
    data = bytearray(nbytes)
    for i, b in enumerate(bits):
        if b:
            data[i // 8] |= 1 << (i % 8)
    return struct.pack(">BHHB", 15, addr, len(bits), nbytes) + bytes(data)

def pdu_mask_write(addr, and_mask, or_mask):     # FC22
    return struct.pack(">BHHH", 22, addr, and_mask, or_mask)

def pdu_read_write(raddr, rqty, waddr, values):  # FC23
    return struct.pack(">BHHHHB", 23, raddr, rqty, waddr, len(values), 2 * len(values)) + \
        b"".join(struct.pack(">H", v) for v in values)

def pdu_diag(sub, data=0):                       # FC8
    return struct.pack(">BHH", 8, sub, data)


def exception_adu(tid, unit, fc, code):
    return adu(tid, unit, bytes([fc | 0x80, code]))


def summarize(pdu):
    """Best-effort (fc, addr, qty) for logging; never raises."""
    fc = pdu[0] if pdu else -1
    addr = qty = None
    try:
        if fc in (1, 2, 3, 4, 5, 6, 15, 16):
            addr, qty = struct.unpack(">HH", pdu[1:5])
        elif fc == 22:
            addr = struct.unpack(">H", pdu[1:3])[0]
        elif fc == 23:
            addr, qty = struct.unpack(">HH", pdu[1:5])
    except struct.error:
        pass
    return fc, addr, qty


async def read_frame(reader, timeout=5.0):
    """Read exactly one ADU from an asyncio StreamReader. Raises on EOF/timeout/invalid length."""
    import asyncio
    hdr = await asyncio.wait_for(reader.readexactly(7), timeout)
    _, _, length, _ = struct.unpack(">HHHB", hdr)
    if length < 2 or length > 254:
        raise ValueError("invalid MBAP length %d" % length)
    body = await asyncio.wait_for(reader.readexactly(length - 1), timeout)
    return hdr + body
