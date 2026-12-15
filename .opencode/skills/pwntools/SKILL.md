---
name: Pwntools
description: Pwntools usage patterns for HTB pwn exploit development.
metadata:
  category: tool
---

# Pwntools

## Minimal template
```python
#!/usr/bin/env python3
from pwn import *

context.binary = elf = ELF('./chal', checksec=False)
# context.log_level = 'debug'

def start():
    if args.REMOTE:
        host, port = args.HOST, int(args.PORT)
        return remote(host, port)
    return process(elf.path)

io = start()
# io.sendlineafter(b'> ', payload)
io.interactive()
```

## Common patterns
- `p64()/u64()` for packing.
- `cyclic()`/`cyclic_find()` for offsets.
- `ROP(elf)` to build chains.
- `fmtstr_payload()` for format strings (use carefully).

## Tips
- Match local/remote libc/loader.
- Keep exploit reproducible; log offsets and addresses.
- Use `pause()` for debugger attach when local.

## Output
Working exploit script + usage (`python3 exploit.py REMOTE HOST=... PORT=...`).
