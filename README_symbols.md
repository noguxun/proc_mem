# Symbol-Based Memory Analysis

## Overview
These tools correlate memory regions with binary symbols to identify exactly what's consuming memory in your process.

## Tools Available

### 1. Python Symbol Analyzer (Recommended)
```bash
./symbol_analyzer.py /path/to/binary PID
```

**Features:**
- Comprehensive symbol analysis
- Automatic base address detection
- Memory region correlation
- Detailed output with statistics

### 2. Shell Script (Lightweight alternative)
```bash
./find_symbols.sh /path/to/binary PID
```

**Features:**
- No Python dependency
- Quick analysis
- Good for basic symbol lookup

## Usage Examples

### For your pasta binary:
```bash
# Find the PID of your pasta process
pgrep pasta

# Analyze with Python tool (detailed)
./symbol_analyzer.py /home/xugu/bin/pasta $(pgrep pasta)

# Or use shell script (simple)
./find_symbols.sh /home/xugu/bin/pasta $(pgrep pasta)
```

### Understanding the Output

#### Large Symbols in your binary:
From your `nm` output, these are the memory-heavy symbols:
- **`flowtab`**: 15MB - Flow table for network connections
- **`tcp_buf_discard`**: 16MB - TCP buffer for discarded packets  
- **`tcp_migrate_rcv_queue`**: 64MB - TCP migration receive queue
- **`tcp_migrate_snd_queue`**: 64MB - TCP migration send queue
- **`pkt_buf`**: 8MB - Packet buffer
- **`tcp_payload`**: 8MB - TCP payload buffer

#### Memory Region Analysis:
The tools will show you:
```
Region: 0x000055e98fbbc000 - 0x000055e99a7f7000
  Name: [anonymous]
  RSS: 13048 KB
  Symbols in this region:
    tcp_migrate_rcv_queue                     65536 KB  0x000055e98fbbc000
    ✓ Symbols account for most RSS in this region
```

## Troubleshooting

### Permission Issues:
If you get "Permission denied":
```bash
# Run as root or with appropriate permissions
sudo ./symbol_analyzer.py /home/xugu/bin/pasta PID
```

### Symbol Loading Issues:
If symbols aren't found:
```bash
# Check if binary has symbols
nm /home/xugu/bin/pasta | head
file /home/xugu/bin/pasta

# For stripped binaries, you might need debug symbols
```

### Base Address Detection:
If base address detection fails:
```bash
# Manually check process memory layout
cat /proc/PID/maps | grep pasta
```

## Expected Results for Your Case

Based on your symbols, you should see that your large anonymous regions contain:

1. **Network buffers** (`tcp_migrate_*` queues - 128MB total)
2. **Flow tables** (`flowtab` - 15MB)  
3. **Packet buffers** (`pkt_buf`, `tcp_payload` - 16MB total)

This explains why you have large anonymous memory regions - they're actually well-defined data structures for network packet processing and TCP connection migration.

## Performance

Both tools are fast because they:
- Use existing `/proc/PID/smaps` data (no page-by-page analysis)
- Parse symbols once and correlate efficiently
- Only analyze regions with significant RSS

This approach is thousands of times faster than your original page-by-page method while providing much more useful information.
