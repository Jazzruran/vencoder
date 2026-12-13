# TODO: REORDER EVERYTHING!

from pwn import asm #, context, gdb, process
from z3 import BitVec, BitVecNumRef, If, Solver, sat

REGISTERS = {
    'rax': 0,
    'rcx': 1,
    'rdx': 2,
    'rbx': 3,
    'rsp': 4,
    'rbp': 5,
    'rsi': 6,
    'rdi': 7,
}

# we can't do `add byte ptr [rsp], xx`
ZERO_RM = REGISTERS.copy()
del ZERO_RM['rsp']

ZERO_REG = {
    'al': 0,
    'cl': 1,
    'dl': 2,
    'bl': 3,
    'ah': 4,
    'ch': 5,
    'dh': 6,
    'bh': 7,
}

def gen_zero_pad(rm: str = 'rax', reg: str = 'bl') -> bytes:
    if rm not in ZERO_RM:
        raise VenetianException(f'cannot generate padding with {rm} as R/M')
    elif reg not in ZERO_REG:
        raise VenetianException(f'cannot generate padding with {reg} as REG')

    byte = 1 << 6 | ZERO_REG[reg] << 3 | ZERO_RM[rm]

    return bytes([0x00, byte, 0x00])

def gen_add_opcode(rm: str, reg: str) -> bytes:
    if rm not in ZERO_REG:
        raise VenetianException(f'cannot generate add R/M, REG with {rm} as R/M')
    if reg not in ZERO_REG:
        raise VenetianException(f'cannot generate add R/M, REG with {reg} as REG')

    byte = 0b11000000 | ZERO_REG[reg] << 3 | ZERO_REG[rm]

    return bytes([0x00, byte]) # don't forget about that little-endian thing

# maybe not really optimized, but the logic is understandable i guess
def calc_mov_stub_len(counter: int, shellcode: bytes) -> int:
    len = 0
    to_change = shellcode[::2]
    for byte in to_change:
        if byte == 0x00:
            counter += 2
            len     += 2
        else:
            counter += 2
            len     += 8

        if counter & 0x100:
            counter = counter & 0xff
            len     += 2

    return len

# TODO: do i need to do something with it or not?
class VenetianException(Exception):
    pass

class VenetianShellcode:
    def __init__(self):
        self._zero_reg: str
        self._zero_pad: bytes
        self._one_reg: str

    def _gen_mov_stub(self, counter: int, shellcode: bytes) -> bytes:
        mov_stub = b''
        to_change = shellcode[::2] # every even byte
        for byte in to_change:
            if byte == 0x00:
                counter += 2
                part = b'\x00\xd0' # add al, dl
            else:
                # add byte ptr [rax], bl
                # mov byte ptr [rax], BYTE
                # add al, dl
                part =  self._zero_pad
                part += bytes([0xc6, 0x00, byte])
                part += b'\x00\xd0'
                counter += 2

            # check overflow
            if counter & 0x100:
                part += b'\x00\xcc' if self._one_reg == 'cl' else b'\x00\xdc' # add ah, cl OR add ah, bl
                counter = counter & 0xff

            mov_stub += part

        return mov_stub

    def _gen_setup(self, register: str) -> bytes:
        # TODO: rewrite this horrible explanation
        # I suppose I need to explain this
        # I used bytecode directly because keystone is too intelligent and optimizes one thing that holds the entire thing together
        #
        # Shortly, this setup's execution should consistently output something like this:
        # rax = address
        # rbx = 0x????????????00[00/01] (depends on where the address was contained)
        # rcx = 0x????????????00[01/00]
        # rdx = 0x????????????0002

        setup = b''

        # edge case. i don't wanna accidentaly zero an address.
        if register != 'rbx':
            setup = b'\xb3\x00' # mov bl, 0
            self._zero_reg = 'bl'
            self._one_reg = 'cl'
        else:
            setup = b'\xb1\x00' # mov cl, 0
            self._zero_reg = 'cl'
            self._one_reg = 'bl'

        zero_pad     = gen_zero_pad(register if register != 'rsp' else 'rbp', self._zero_reg)
        zero_pad_rax = gen_zero_pad('rax', self._zero_reg)

        # puts provided address in rax AND makes a 1 out of 0 in the way
        setup += bytes([0b01010000 | REGISTERS[register]]) # push {register}
        setup += zero_pad
        setup += b'\x6a\x00' # push 0
        setup += b'\x54'     # push rsp
        setup += zero_pad
        setup += b'\x58'     # pop rax (so that rax = rsp = [0])
        setup += zero_pad
        setup += b'\xfe\x00' # inc byte ptr [rax]
        setup += b'\x59' if self._one_reg == 'cl' else b'\x5b' # either pop rcx or pop rbx

        # zeroes some registers for usage in the next step
        setup += zero_pad_rax
        setup += b'\xb2\x00' # mov dl, 0
        setup += b'\xb6\x00' # mov bh, 0

        # puts that address (finally)
        setup += b'\x58'     # pop rax (so rax points to that memory)

        # makes dl = 2
        setup += b'\x00\xca' if self._one_reg == 'cl' else b'\x00\xda' # add dl, cl OR add dl, bl
        setup += b'\x00\xd2' # add dl, dl

        self._zero_pad = zero_pad_rax

        return setup

    def _calc_ax_val(self, offset_logic_len: int, setup_len: int, shellcode: bytes, register_least: int, offset: int) -> int:
        init_len = setup_len + offset_logic_len
        counter = register_least + offset + init_len + 1

        mov_len = calc_mov_stub_len(counter, shellcode)
        ax = init_len + mov_len
        if ax > 0xffff:
            raise VenetianException(f"whoopsie, I can't create this shellcode because I need to set rax = {ax} which is impossible (technically possible)")

        return ax

    # slow... but it's the easiest way i think
    # maybe i need to add more comments
    def _gen_offset_logic(self, init_regs: dict, target_regs: dict, steps_count: int) -> bytes | None:
        reg_names = ['al', 'bl', 'cl', 'dl', 'ah', 'bh']
        ah_idx = reg_names.index('ah')

        s = Solver()

        regs = [
            [BitVec(f'{name}_{t}', 8) for name in reg_names]
            for t in range(steps_count + 1)
        ]

        dst_ops = [ BitVec(f'dst_{x}', 3) for x in range(steps_count) ]
        src_ops = [ BitVec(f'src_{x}', 3) for x in range(steps_count) ]

        # init registers
        for idx, name in enumerate(reg_names):
            s.add(regs[0][idx] == init_regs[name])

        for t in range(steps_count):
            dst = dst_ops[t]
            src = src_ops[t]

            s.add(src != ah_idx)

            src_val = regs[t][0]
            for i in range(1, len(reg_names)-1):
                src_val = If(src == i, regs[t][i], src_val)

            for i in range(len(reg_names)-1):
                next_val = If(dst == i, regs[t][i] + src_val, regs[t][i])
                s.add(regs[t + 1][i] == next_val)

        # solution condition
        checked_regs = ['al', 'bl', 'cl', 'dl', 'ah']
        for name in checked_regs:
            idx = reg_names.index(name)
            s.add(regs[steps_count][idx] == target_regs[name])

        # check solution and build a shellcode
        if s.check() == sat:
            model = s.model()
            bytecode = b''
            for t in range(steps_count):
                dst_val = model[dst_ops[t]]
                src_val = model[src_ops[t]]
                assert isinstance(dst_val, BitVecNumRef)
                assert isinstance(src_val, BitVecNumRef)

                dst_i = dst_val.as_long()
                src_i = src_val.as_long()
                print(src_i)
                bytecode +=  gen_add_opcode(reg_names[dst_i], reg_names[src_i])
            return bytecode
        else:
            return None

    # looks..... bad. rewrite it
    def _gen_add_stub(self, register_least: int, offset: int, limit: int, setup_len: int, shellcode: bytes) -> bytes:
        for i in range(1, limit+1):
            ax = self._calc_ax_val(i*2, setup_len, shellcode, register_least, offset)

            delta_ah = (ax >> 8) - (register_least >> 8)
            al       = (ax & 0xff)

            init = {
                'al': register_least & 0xff, # takes first byte
                'ah': register_least >> 8,   # takes second byte
                self._zero_reg: 0,
                self._one_reg: 1,
                'dl': 2,
                'bh': 0, # z3 also need some "personal space"
            }
            target = {
                'al': al,
                'ah': delta_ah,
                self._zero_reg: 0,
                self._one_reg: 1,
                'dl': 2,
            }

            res = self._gen_offset_logic(init, target, i)

            if res:
                print(hex(ax))
                return res

        raise VenetianException(f"Whoops! it looks like I couldn't make it into add_stub_limit ({limit})")

    # TODO: shellcode can be both even-nulled as well as odd-nulled. need to remember that
    def encode(self, shellcode: bytes, register: str = 'rax', register_least: int = 0, offset: int = 0, add_stub_limit: int = 30):
        if register.lower() not in REGISTERS:
            raise VenetianException(f"register {register} is not valid or cannot be used")
        if offset > 0xFFF:
            # TODO: uhm...
            print("heyo! just wanted to say that big offsets MAY NOT WORK, and DONT expect me to do some kind of black magic! I'm just a small little python library, I'm not an all-powerful baing and my author is BAD at programing... like.... exceptionally bad. haven't seen a worse developer in my life lmao")

        register_least &= 0xFFFF

        setup    = self._gen_setup(register.lower())
        add_stub = self._gen_add_stub(register_least, offset, add_stub_limit, len(setup), shellcode)
        mov_stub = self._gen_mov_stub(len(setup+add_stub), shellcode)

        last_part = bytearray()
        print(last_part)
        for i in range(len(shellcode)):
            if i % 2:
                last_part.append(shellcode[i])
            else:
                last_part.append(0x00)

        print(last_part)
        payload = setup + add_stub + mov_stub + last_part

        for byte in payload[1::2]:
            if byte != 0x00:
                raise VenetianException("Something's gone wrong!")

        return payload

    # needs more consideration. ill uncomment it when im ready
#     def encode_stager(self, register: str = 'rax', register_least: int = 0, offset: int = 0, add_stub_limit: int = 30) -> bytes:
#         # TODO: do that thing properly
#         stager = bytes(asm('''
#                 /* rax points to (sometimes) last byte */
#                 /* I can use it to read() to it        */
#             xor rdi, rdi        /* first arg = 0               */
#             mov rsi, rax        /* second arg = pointer        */
#             mov rdx, 0xff000000 /* third arg = a large integer */
#             xor rax, rax        /* rax = sys_read              */
#             syscall             /* read(0, address, large_num) */
#             nop
#         '''))
#
#         return self.encode(stager, register, register_least, offset, add_stub_limit)
