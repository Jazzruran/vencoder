# Vencoder

Vencoder is a simple python library which can transform any amd64 shellcode into
venetian (unicode).

# Installation

```sh
pip install vencoder
```

> no dependencies

or dev version:

```sh
git clone git@github.com:Jazzruran/vencoder.git
cd vencoder
pip install -e .
```

# Requirments

1. the page that contains the shellcode must be writeable,
2. one of the supported registers (`rax`, `rcx`, `rdx`, `rbx`, `rbp`, `rsi`, `rdi`)
must contain an address pointing to (or close to) the shellcode
3. you should know the least significant 2 byte of the address of the pointer
(in most cases can be left as `0`)

Additionally, the encoder uses the stack when setting everything up, so `rsp`
preferably should not be located near the shellcode. (it's okay if it points right
at the start)

# How it works

Basically, the shellcode is divided into 4 parts: `setup`, `add stub`, `mov stub`,
and `actual shellcode`.

- `setup` - moves the register's value into `rax` to init the counter, and sets up
necessary additional registers.
- `add stub` - tweaks `rax` so it points exactly at the `actual shellcode` part.
it uses BFS in order to achieve that (I used z3 in the first commit, but it was
slow)
- `mov stub` - uses `rax` to restore bytes in the `actual shellcode` that were lost
because of the "venetianization"
- `actual shellcode` - the shellcode you provided, with half of its bytes missing.
those bytes are restored by `mov stub` at runtime.

for a more detailed description, see (not yet, I'm still working on it)

# Parameters

`def encode(self, shellcode: bytes, register: str = 'rax', register_least: int = 0, offset: int = 0, even_nulled: tuple[str, str] | None = None, padding: int = 0, add_stub_limit: int = 15, debug: bool = False)`

- `shellcode` - the shellcode you want to encode
- `register` - register that contains pointer to the shellcode (allowed registers:
`rax`, `rcx`, `rdx`, `rbx`, `rbp`, `rsi`, `rdi`)
- `register_least` - the first 2 bytes of a register that contains a pointer to
your shellcode (can be left as zero in most cases, change only if it doesn't work)
- `offset` - offset from the pointer to the actual shellcode. formula:
`register_address - actual_address`
- `even_nulled` - if provided, will generate shellcode that starts with `\x00`.
It prepends `add byte ptr [even_nulled[0]+0x0], even_nulled[1]` (opcode mask: 
`00 FF 00`) to the encoded shellcode. example:
`even_nulled=('rbp', 'bl')` will prepend `add byte ptr [rbp], bl`, which is `00 5d 00`
in the bytecode. Typically, a combination of `rbp` + `any other 1-byte register` works
just fine. However, it won't work if `rbp` points to any part of the shellcode
and the second register has a non-zero value. Allowed registers for the index 0:
`rax`, `rcx`, `rdx`, `rbx`, `rbp`, `rsi`, `rdi`. And for index 1: `al`, `cl`, `dl`,
`bl`, `ah`, `ch`, `dh`, `bh`.
- `padding` - count of bytes to prepend to the actual shellcode, must be divisible
by 2 (to prevent UB). offset, if provided, should point at the start of the padding,
not the shellcode. (default=0)
- `add_stub_limit` - limits the number of steps the shellcode may use to align
the register so it points exactly at the location of the to-be-decoded shellcode
(usually you don't need to change it)
- `debug` - prints some useful information

> the `actual address` and `address in register` must share the same 6 upper bytes.
for the shellcode to work.

most likely you won't need all these parameters

# Examples

The most basic one:

```py
from pwn import asm, context, hexdump, shellcraft
from vencoder import VenetianShellcode

context.arch='amd64'

shellcode = asm(shellcraft.sh())

enc_shellcode = VenetianShellcode().encode(shellcode)
print(hexdump(enc_shellcode))
```

More advanced one:

```py
from pwn import asm, context, disasm, hexdump, shellcraft
from vencoder import VenetianShellcode

context.arch='amd64'

shellcode = asm(shellcraft.sh())

# Suppose rbx = 0x00007ffff7fbf308, the shellcode has 0x50 bytes of
# padding, and is located at 0x00007ffff7fbe790.
# (yep, it actually works)
enc_shellcode = VenetianShellcode().encode(shellcode, register='rbx', register_least=0x308, offset=0xb78, padding=0x50)
print(hexdump(enc_shellcode))
print(disasm(enc_shellcode))
```

# References
[https://github.com/zhouzq-thu/z3ncoder](https://github.com/zhouzq-thu/z3ncoder)

[https://github.com/veritas501/ae64](https://github.com/veritas501/ae64)

my post which is not out yet :(
