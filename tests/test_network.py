"""Simple Network Protocol and Graphics Output tests.

These drive the protocols from guest code, because the property worth pinning
is the call contract: which offset holds which function, which status a call
returns in a given state, and what the emulator records so a failing boot can
be diagnosed afterwards.

The handler argument order is the protocol's, so the guest has to pass ``This``
first: ``Transmit(This, header_size, buffer_size, buffer, src, dest, protocol)``
is six arguments plus ``This``, and everything past the fourth lands on the
stack -- which is exactly the kind of detail a hand-written payload gets wrong.
"""

from emuefi import Emulator, FakeVolume, pebuild
from emuefi.constants import EFI_NOT_READY, EFI_NOT_STARTED


def _boot(**kwargs):
    return Emulator(pebuild.build("    ret\n"), volumes=[FakeVolume("FS0")],
                    **kwargs)


# ------------------------------------------------------------------- SNP state
def test_snp_starts_stopped():
    assert _boot().snp.started is False


def test_snp_mac_is_six_bytes():
    assert len(_boot().snp.mac) == 6


def test_snp_mtu_default():
    assert _boot().snp.mtu == 1500


# ------------------------------------------------------------------- Transmit
TRANSMIT = """
    sub rsp, 0x48
    mov r11, [__DATA__ + 0]              # SNP table pointer injected by Python
    # Transmit(This, header, size, buf, src, dst, proto)
    mov rcx, r11
    xor rdx, rdx                         # HeaderSize = 0
    mov r8, {size}                       # BufferSize
    lea r9, [__DATA__ + 16]              # Buffer
    mov qword ptr [rsp+0x20], 0          # SrcAddr
    mov qword ptr [rsp+0x28], 0          # DstAddr
    mov qword ptr [rsp+0x30], 0x0800     # Protocol
    call qword ptr [r11+0x60]
    add rsp, 0x48
    ret
"""


def _snp_call(template, size=4):
    emu = _boot()
    data = pebuild.qword(emu.snp_protocol) + b"\xAA" * 16
    image = pebuild.build(template.format(size=size), data=data)
    return Emulator(image, volumes=[FakeVolume("FS0")]).run()


def test_transmit_before_start_reports_not_started():
    emu = _snp_call(TRANSMIT)
    assert emu.fault is None, emu.fault
    assert emu.statuses_of("SNP.Transmit") == [EFI_NOT_STARTED]


def test_transmit_after_start_succeeds_and_records_frame():
    """The frame bytes really are copied out of guest memory."""
    emu = _boot()
    data = pebuild.qword(emu.snp_protocol) + b"\xAA" * 16
    emu2 = Emulator(pebuild.build(TRANSMIT.format(size=4), data=data),
                    volumes=[FakeVolume("FS0")])
    emu2.snp.started = True
    emu2.run()
    assert emu2.fault is None, emu2.fault
    assert emu2.statuses_of("SNP.Transmit") == [0]
    assert emu2.snp.tx_frames == [b"\xAA" * 4]


# ------------------------------------------------------------------- Receive
RECEIVE = """
    sub rsp, 0x48
    mov r11, [__DATA__ + 0]
    mov rcx, r11
    lea rdx, [__DATA__ + 16]             # &HeaderSize
    lea r8, [__DATA__ + 24]              # &BufferSize
    lea r9, [__DATA__ + 32]              # Buffer
    mov qword ptr [rsp+0x20], 0
    mov qword ptr [rsp+0x28], 0
    mov qword ptr [rsp+0x30], 0
    call qword ptr [r11+0x68]
    add rsp, 0x48
    ret
"""


def test_receive_before_start_reports_not_started():
    emu = _boot()
    data = pebuild.qword(emu.snp_protocol) + bytes(64)
    emu2 = Emulator(pebuild.build(RECEIVE, data=data),
                    volumes=[FakeVolume("FS0")]).run()
    assert emu2.statuses_of("SNP.Receive") == [EFI_NOT_STARTED]


def test_receive_with_empty_queue_reports_not_ready():
    emu = _boot()
    data = pebuild.qword(emu.snp_protocol) + bytes(64)
    emu2 = Emulator(pebuild.build(RECEIVE, data=data),
                    volumes=[FakeVolume("FS0")])
    emu2.snp.started = True
    emu2.run()
    assert emu2.statuses_of("SNP.Receive") == [EFI_NOT_READY]


# Receive with real SrcAddr/DestAddr out-buffers, so the MAC write-back is
# observable. Layout: table ptr, HeaderSize, BufferSize, Buffer, Src, Dest,
# Protocol, each 8 bytes wide except the 6-byte MAC buffers.
RECEIVE_MACS = """
    sub rsp, 0x48
    mov r11, [__DATA__ + 0]
    mov rcx, r11
    lea rdx, [__DATA__ + 16]             # &HeaderSize
    lea r8, [__DATA__ + 24]              # &BufferSize
    lea r9, [__DATA__ + 32]              # Buffer
    lea rax, [__DATA__ + 112]            # &SrcAddr
    mov qword ptr [rsp+0x20], rax
    lea rax, [__DATA__ + 120]            # &DestAddr
    mov qword ptr [rsp+0x28], rax
    lea rax, [__DATA__ + 128]            # &Protocol
    mov qword ptr [rsp+0x30], rax
    call qword ptr [r11+0x68]
    add rsp, 0x48
    ret
"""


def _receive_with_buffer(frame):
    """Run a Receive with room in the buffer; return the emulator and the
    absolute address of the data blob so out-parameters can be read back."""
    emu = _boot()
    blob = bytearray(pebuild.qword(emu.snp_protocol) + bytes(200))
    blob[24:32] = pebuild.qword(len(frame))          # BufferSize in
    layout = pebuild.build_ex(RECEIVE_MACS, data=bytes(blob))
    emu2 = Emulator(layout.image, volumes=[FakeVolume("FS0")])
    emu2.snp.started = True
    emu2.snp.rx_queue.append(frame)
    emu2.run()
    emu2.data_address = layout.data_address
    return emu2


FRAME = (bytes.fromhex("020000000002")          # destination MAC
         + bytes.fromhex("020000000001")        # source MAC
         + b"\x08\x00" + b"payload")


def test_receive_copies_the_frame_into_the_buffer():
    emu = _receive_with_buffer(FRAME)
    assert emu.fault is None, emu.fault
    assert emu.statuses_of("SNP.Receive") == [0]
    assert emu.read(emu.data_address + 32, len(FRAME)) == FRAME


def test_receive_writes_back_source_and_destination_mac():
    """SrcAddr/DestAddr are out-parameters, and a driver filters on them.

    Leaving them unwritten hands the caller whatever its buffer happened to
    contain, which reads as "the packet came from nowhere" -- a bug that only
    shows up when the driver's filter rejects a packet it should have accepted.
    Frame layout is dest[0:6], src[6:12], ethertype[12:14].
    """
    emu = _receive_with_buffer(FRAME)
    assert emu.read(emu.data_address + 112, 6) == FRAME[6:12]      # SrcAddr
    assert emu.read(emu.data_address + 120, 6) == FRAME[0:6]       # DestAddr


def test_receive_reports_the_ethertype_it_saw():
    emu = _receive_with_buffer(FRAME)
    assert emu.read_u16(emu.data_address + 128) == 0x0800


def test_receive_with_short_buffer_reports_required_size():
    """A driver sizes its buffer from this, then calls again."""
    emu = _boot()
    blob = bytearray(pebuild.qword(emu.snp_protocol) + bytes(200))
    blob[24:32] = pebuild.qword(4)                   # far too small
    layout = pebuild.build_ex(RECEIVE_MACS, data=bytes(blob))
    emu2 = Emulator(layout.image, volumes=[FakeVolume("FS0")])
    emu2.snp.started = True
    emu2.snp.rx_queue.append(FRAME)
    emu2.run()

    from emuefi.constants import EFI_BUFFER_TOO_SMALL

    assert emu2.statuses_of("SNP.Receive") == [EFI_BUFFER_TOO_SMALL]
    assert emu2.read_u64(layout.data_address + 24) == len(FRAME)


# ------------------------------------------------------------------- GOP
def test_gop_starts_at_mode_zero():
    emu = _boot()
    assert emu.gop.mode == 0
    assert emu.gop.supported_modes >= 1


def test_gop_set_mode_records_selection():
    """GOP function order: QueryMode 0x00, SetMode 0x08, Blt 0x10.

    (EFI_GRAPHICS_OUTPUT_PROTOCOL puts QueryMode, SetMode, Blt at 0, 8, 16 --
    there is no Blt-only table here, unlike SimpleTextOutput.)
    """
    asm = """
        sub rsp, 0x38
        mov r11, [__DATA__ + 0]
        mov rcx, r11
        mov rdx, 0
        call qword ptr [r11+0x10]
        add rsp, 0x38
        ret
    """
    emu = _boot()
    data = pebuild.qword(emu.gop_protocol)
    emu2 = Emulator(pebuild.build(asm, data=data),
                    volumes=[FakeVolume("FS0")]).run()
    assert emu2.fault is None, emu2.fault
    assert emu2.called("GOP.SetMode")


def test_gop_invalid_mode_is_unsupported():
    asm = """
        sub rsp, 0x38
        mov r11, [__DATA__ + 0]
        mov rcx, r11
        mov rdx, 99
        call qword ptr [r11+0x10]
        add rsp, 0x38
        ret
    """
    emu = _boot()
    data = pebuild.qword(emu.gop_protocol)
    emu2 = Emulator(pebuild.build(asm, data=data),
                    volumes=[FakeVolume("FS0")]).run()
    assert emu2.statuses_of("GOP.SetMode")[0] != 0
    assert emu2.gop.mode == 0
