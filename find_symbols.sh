#!/bin/bash
# Simple shell script to find symbols in memory regions
# Usage: ./find_symbols.sh /path/to/binary PID

BINARY="$1"
PID="$2"

if [ $# -ne 2 ]; then
    echo "Usage: $0 <binary_path> <pid>"
    echo "Example: $0 /home/xugu/bin/pasta 1234"
    exit 1
fi

if [ ! -f "$BINARY" ]; then
    echo "Error: Binary $BINARY not found"
    exit 1
fi

if [ ! -d "/proc/$PID" ]; then
    echo "Error: Process $PID not found"
    exit 1
fi

echo "Analyzing memory regions for process $PID using symbols from $BINARY"
echo "================================================================="

# Get the base address where the binary is loaded
BASE_ADDR=$(grep -E "r-xp.*$BINARY" /proc/$PID/maps 2>/dev/null | head -1 | cut -d'-' -f1)
if [ -z "$BASE_ADDR" ]; then
    # Try without full path
    BASE_ADDR=$(grep -E "r-xp" /proc/$PID/maps | head -1 | cut -d'-' -f1)
fi

if [ -z "$BASE_ADDR" ]; then
    echo "Error: Could not find base address for binary in process memory"
    exit 1
fi

BASE_ADDR_DEC=$((0x$BASE_ADDR))
echo "Binary base address: 0x$BASE_ADDR ($BASE_ADDR_DEC)"
echo

# Get largest symbols from binary
echo "Largest symbols in binary (>=100KB):"
echo "====================================="
nm -S --size-sort -C "$BINARY" 2>/dev/null | tail -20 | while read addr size type name; do
            if [ ! -z "$size" ] && [ "$size" != "0000000000000000" ]; then
            size_dec=$((0x$size))
            size_kb=$((size_dec / 1024))
            addr_dec=$((0x$addr))
            mem_addr=$((BASE_ADDR_DEC + addr_dec))
            # Only show symbols >= 100 KB
            if [ $size_kb -ge 100 ]; then
                printf "%-50s %8d KB  0x%016x\n" "$name" "$size_kb" "$mem_addr"
            fi
        fi
done
echo

# Analyze large memory regions
echo "Memory regions with significant RSS:"
echo "===================================="

# Function to check if an address range contains any symbols
check_symbols_in_range() {
    local region_start=$1
    local region_end=$2
    local found_symbols=0
    
    nm -S --size-sort -C "$BINARY" 2>/dev/null | while read addr size type name; do
        if [ ! -z "$size" ] && [ "$size" != "0000000000000000" ]; then
            addr_dec=$((0x$addr))
            size_dec=$((0x$size))
            symbol_mem_start=$((BASE_ADDR_DEC + addr_dec))
            symbol_mem_end=$((symbol_mem_start + size_dec))
            
            # Check if symbol overlaps with region
            if [ $symbol_mem_start -lt $region_end ] && [ $symbol_mem_end -gt $region_start ]; then
                size_kb=$((size_dec / 1024))
                if [ $size_kb -gt 0 ]; then
                    printf "    %-40s %8d KB  0x%016x\n" "$name" "$size_kb" "$symbol_mem_start"
                    found_symbols=1
                fi
            fi
        fi
    done
    
    return $found_symbols
}

# Parse smaps to find large regions
awk '
/^[0-9a-f]+-[0-9a-f]+ / {
    split($1, addr, "-")
    start = "0x" addr[1]
    end = "0x" addr[2]
    perms = $2
    name = ""
    for(i=6; i<=NF; i++) name = name $i " "
    if(name == "") name = "[anonymous]"
    rss = 0
    pss = 0
}
/^Rss:/ { rss = $2 }
/^Pss:/ { 
    pss = $2
    if(rss > 1024) {
        size = (strtonum(end) - strtonum(start)) / 1024
        printf "%s %s %s %d %d %d %s\n", start, end, perms, size, rss, pss, name
    }
}
' /proc/$PID/smaps 2>/dev/null | while read start end perms size_kb rss pss name; do
    echo
    echo "Region: $start - $end"
    echo "  Name: $name"
    echo "  Perms: $perms"
    echo "  Size: ${size_kb} KB"
    echo "  RSS: ${rss} KB"
    echo "  PSS: ${pss} KB"
    
    start_dec=$(printf "%d" "$start")
    end_dec=$(printf "%d" "$end")
    
    echo "  Symbols in this region:"
    
    # Check for symbols in this region
    symbols_found=0
    nm -S --size-sort -C "$BINARY" 2>/dev/null | while read addr size type symbol_name; do
        if [ ! -z "$size" ] && [ "$size" != "0000000000000000" ]; then
            addr_dec=$((0x$addr))
            size_dec=$((0x$size))
            symbol_mem_start=$((BASE_ADDR_DEC + addr_dec))
            symbol_mem_end=$((symbol_mem_start + size_dec))
            
            # Check if symbol overlaps with region
            if [ $symbol_mem_start -lt $end_dec ] && [ $symbol_mem_end -gt $start_dec ]; then
                size_kb=$((size_dec / 1024))
                # Only show symbols >= 100 KB
                if [ $size_kb -ge 100 ]; then
                    printf "    %-40s %8d KB  0x%016x\n" "$symbol_name" "$size_kb" "$symbol_mem_start"
                    symbols_found=1
                fi
            fi
        fi
    done
    
    if [ $symbols_found -eq 0 ]; then
        echo "    (No symbols >=100KB found in this region)"
    fi
done
