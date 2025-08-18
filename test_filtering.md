# 100KB Symbol Filtering Test

## What Changed
Both tools now filter symbols to only show those >= 100KB:

### Before (showing all symbols):
```
Symbols in this region:
  - small_function                     2 KB
  - medium_buffer                     45 KB  
  - large_array                     5000 KB
  - tiny_var                           1 KB
```

### After (100KB+ only):
```
Large symbols (>=100KB) in this region:
  - large_array                     5000 KB
  + 3 smaller symbols: 48 KB
```

## Benefits
- **Focus on major memory consumers**
- **Cleaner output** - no noise from tiny symbols
- **Still counts small symbols** in totals
- **Clear summary** of filtered-out symbols

## Usage Examples

With your pasta binary symbols:
- `tcp_migrate_rcv_queue` (65536 KB) ✓ Will show
- `tcp_migrate_snd_queue` (65536 KB) ✓ Will show  
- `flowtab` (15359 KB) ✓ Will show
- `pkt_buf` (8192 KB) ✓ Will show
- `small_function` (2 KB) ✗ Filtered out
- `config_var` (1 KB) ✗ Filtered out

## Expected Output Format

```
Region: 0x000055e98fbbc000 - 0x000055e99a7f7000
  Large symbols (>=100KB) in this region:
    - tcp_migrate_rcv_queue
      Size: 65536 KB
    - flowtab  
      Size: 15359 KB
    + 45 smaller symbols: 234 KB
  Total symbol virtual size: 81129 KB
```

This focuses on the symbols that actually matter for memory analysis!
