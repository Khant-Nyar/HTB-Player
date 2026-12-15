---
name: Ghidra
description: Ghidra workflow for static reverse engineering of HTB binaries.
metadata:
  category: tool
---

# Ghidra

## Workflow
1. Create project, import binary (keep original).
2. Auto-analyze with defaults (adjust if packed/stripped).
3. Start at entry/main/WinMain; follow strings/xrefs.
4. Rename functions/variables as understanding grows.
5. Inspect decompiler + disassembly for validation logic.
6. Identify key checks (length, transform, compare, crypto).

## Tips
- Use Defined Strings and References windows.
- Check function call graph for input->compare path.
- For C++/stripped binaries, look for vtables/constructors and common patterns.
- Export notes: function addresses, algorithm summary.

## Headless (if available)
```bash
analyzeHeadless <proj_dir> <proj_name> -import <binary> -postScript <script>
```

## Output
Key functions/addresses, algorithm description, candidate flag/decoder logic.
