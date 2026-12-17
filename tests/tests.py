from __future__ import annotations
import unittest

from pwn import asm, context
from pwn.toplevel import debug
from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_MEM_INVALID,
    UC_MODE_64,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
)
from unicorn.unicorn import Uc
from unicorn.x86_const import (
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

from vencoder import VenetianShellcode
from vencoder.vencoder import VenetianException

context.arch='amd64'

CODE_ADDR = 0x00007ffff7fbf000
STACK_ADDR = 0x00007eefdead0000
MEM_SIZE = 256 * 1024  # 256KB

TYPICALL_SHELLCODE = bytes(asm('mov rcx, 0xdeadbeefcafebabe'))

def hook_mem_invalid(uc, access, address, size, value, user_data):
    rip = uc.reg_read(UC_X86_REG_RIP)
    rax = uc.reg_read(UC_X86_REG_RAX)
    rsp = uc.reg_read(UC_X86_REG_RSP)
    print(
        f"\n[MEM FAULT] access={access} addr={address:#x} size={size} "
        f"at RIP={rip:#x} (RAX={rax:#x}, RSP={rsp:#x}) "
    )
    return False

def run_asm(bytecode: bytes, regs: dict | None = None, code_offset: int = 0, hook: bool = False, max_insns: int = 1000, code_addr: int = CODE_ADDR, stack_addr: int = STACK_ADDR) -> Uc:
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(code_addr, MEM_SIZE, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
    mu.mem_map(stack_addr, MEM_SIZE, UC_PROT_READ | UC_PROT_WRITE)

    mu.mem_write(code_addr+code_offset, bytecode)
    mu.reg_write(UC_X86_REG_RSP, STACK_ADDR + MEM_SIZE//2)
    mu.reg_write(UC_X86_REG_RBP, STACK_ADDR + MEM_SIZE//2)
    if regs != None:
        for reg, value in regs.items():
            mu.reg_write(reg, value)

    if hook:
        mu.hook_add(UC_HOOK_MEM_INVALID, hook_mem_invalid)

    mu.emu_start(code_addr+code_offset, code_addr+code_offset + len(bytecode), count=max_insns)
    return mu

# i think good enough
class Tests(unittest.TestCase):
    def test_plain(self):
        shellcode = VenetianShellcode().encode(TYPICALL_SHELLCODE)
        mu = run_asm(shellcode, {UC_X86_REG_RAX: CODE_ADDR}, hook=True)
        assert mu.reg_read(UC_X86_REG_RCX) == 0xdeadbeefcafebabe

    def test_with_nulls(self):
        shellcode = VenetianShellcode().encode(bytes(asm('mov rcx, 0xde00beef0000babe')))
        mu = run_asm(shellcode, {UC_X86_REG_RAX: CODE_ADDR}, hook=True)
        assert mu.reg_read(UC_X86_REG_RCX) == 0xde00beef0000babe

    def test_null(self):
        shellcode = VenetianShellcode().encode(b'')
        mu = run_asm(shellcode, {UC_X86_REG_RAX: CODE_ADDR}, hook=True)
        assert mu.reg_read(UC_X86_REG_RCX) == 0x1

    def test_small_negative_offset(self):
        shellcode = VenetianShellcode().encode(TYPICALL_SHELLCODE, register_least=0xF000, offset=-0x3B9)
        mu = run_asm(shellcode, {UC_X86_REG_RAX: CODE_ADDR}, code_offset=0x3B9, hook=True)
        assert mu.reg_read(UC_X86_REG_RCX) == 0xdeadbeefcafebabe

    def test_small_positive_offset(self):
        shellcode = VenetianShellcode().encode(TYPICALL_SHELLCODE, register_least=0xF3B9, offset=0x3B9)
        mu = run_asm(shellcode, {UC_X86_REG_RAX: CODE_ADDR+0x3B9}, hook=True)
        assert mu.reg_read(UC_X86_REG_RCX) == 0xdeadbeefcafebabe

    def test_no_add_stub(self):
        shellcode = VenetianShellcode().encode(TYPICALL_SHELLCODE, register_least=0x0, offset=0x47, add_stub_limit=0)
        mu = run_asm(shellcode, {UC_X86_REG_RAX: CODE_ADDR+0x47}, hook=True)
        assert mu.reg_read(UC_X86_REG_RCX) == 0xdeadbeefcafebabe

    def test_all_regs_as_pointers(self):
        registers = {
            'rax': UC_X86_REG_RAX,
            'rcx': UC_X86_REG_RCX,
            'rdx': UC_X86_REG_RDX,
            'rbp': UC_X86_REG_RBP,
            'rbx': UC_X86_REG_RBX,
            'rsi': UC_X86_REG_RSI,
            'rdi': UC_X86_REG_RDI,
        }

        for register in registers:
            shellcode = VenetianShellcode().encode(TYPICALL_SHELLCODE, register=register)
            mu = run_asm(shellcode, {registers[register]: CODE_ADDR}, hook=True)
            assert mu.reg_read(UC_X86_REG_RCX) == 0xdeadbeefcafebabe

    def test_even_nulled(self):
        shellcode = VenetianShellcode().encode(TYPICALL_SHELLCODE, even_nulled=('rbp', 'bl'))
        for byte in shellcode[::2]:
            assert byte == 0x00
        mu = run_asm(shellcode, {UC_X86_REG_RAX: CODE_ADDR}, hook=True)
        assert mu.reg_read(UC_X86_REG_RCX) == 0xdeadbeefcafebabe

    def test_on_stack(self):
        shellcode = VenetianShellcode().encode(TYPICALL_SHELLCODE, register='rsp', register_least=0xf018)
        mu = run_asm(shellcode, {UC_X86_REG_RSP: CODE_ADDR+0x18, UC_X86_REG_RBP: CODE_ADDR+0x18}, code_offset=0x18, hook=True) # +18 to avoid segfault
        assert mu.reg_read(UC_X86_REG_RCX) == 0xdeadbeefcafebabe

    def test_with_padding(self):
        shellcode = VenetianShellcode().encode(TYPICALL_SHELLCODE, padding=0x100)
        mu = run_asm(shellcode, {UC_X86_REG_RAX: CODE_ADDR}, hook=True)
        assert mu.reg_read(UC_X86_REG_RCX) == 0xdeadbeefcafebabe

    def test_readme_advanced(self):
        # straight from the readme
        shellcode = VenetianShellcode().encode(TYPICALL_SHELLCODE, register='rbx', register_least=0xf308, offset=0xb78, padding=0x50)
        mu = run_asm(shellcode, {UC_X86_REG_RBX: 0x00007ffff7fbf308}, code_offset=0x790, code_addr=0x00007ffff7fbe000, hook=True)
        assert mu.reg_read(UC_X86_REG_RCX) == 0xdeadbeefcafebabe

    def test_ax_exception_positive_offset(self):
        for i in range(0x10000, 0x10000000, 0x10000):
            try:
                VenetianShellcode().encode(TYPICALL_SHELLCODE, offset=i)
                assert False
            except VenetianException:
                assert True

    def test_ax_exception_negative_offset(self):
        for i in range(-0x10000, -0x10000000, -0x10000):
            try:
                VenetianShellcode().encode(TYPICALL_SHELLCODE, offset=i)
                assert False
            except VenetianException:
                assert True

#     def test_ax_no_exception_least(self):
#         for i in range(-0xFFFF, 0x10000, 0x1000):
#             try:
#                 VenetianShellcode().encode(TYPICALL_SHELLCODE, register_least=i)
#             except VenetianException:
#                 assert False
#
#     def test_ax_no_exception_offset(self):
#         for i in range(0, 0xFF00, 0x1000):
#             try:
#                 VenetianShellcode().encode(TYPICALL_SHELLCODE, offset=i)
#             except VenetianException:
#                 assert False

if __name__ == "__main__":
    unittest.main(verbosity=2)
