#!/usr/bin/env python3
"""
Symbol-based memory analysis tool
Correlates memory regions with binary symbols to identify what's consuming memory
"""

import sys
import re
import subprocess
import argparse
import os
import struct
from collections import namedtuple
from typing import List, Dict, Optional

Symbol = namedtuple('Symbol', ['address', 'size', 'type', 'name'])
MemRegion = namedtuple('MemRegion', ['start', 'end', 'perms', 'name', 'rss', 'pss'])

class SymbolAnalyzer:
    def __init__(self, binary_path: str):
        self.binary_path = binary_path
        self.symbols = []
        self.base_address = None
        self.page_size = os.sysconf(os.sysconf_names['SC_PAGESIZE'])
        
    def parse_nm_output(self, nm_output: str) -> List[Symbol]:
        """Parse nm -S --size-sort output"""
        symbols = []
        for line in nm_output.strip().split('\n'):
            if not line.strip():
                continue
                
            # Parse nm output: address size type name
            parts = line.split()
            if len(parts) >= 4:
                try:
                    address = int(parts[0], 16)
                    size = int(parts[1], 16)
                    symbol_type = parts[2]
                    name = ' '.join(parts[3:])  # Handle spaces in symbol names
                    
                    symbols.append(Symbol(address, size, symbol_type, name))
                except ValueError:
                    continue
                    
        return symbols
    
    def load_symbols(self) -> bool:
        """Load symbols from binary using nm"""
        try:
            # First check if file exists
            if not os.path.exists(self.binary_path):
                print(f"Error: Binary {self.binary_path} not found")
                return False
                
            result = subprocess.run(
                ['nm', '-S', '--size-sort', '-C', self.binary_path],
                capture_output=True, text=True
            )
            
            if result.returncode != 0:
                print(f"nm command failed with return code {result.returncode}")
                print(f"stderr: {result.stderr}")
                print(f"stdout: {result.stdout}")
                
                # Try without -C flag (demangling) in case that's the issue
                print("Trying without C++ demangling...")
                result = subprocess.run(
                    ['nm', '-S', '--size-sort', self.binary_path],
                    capture_output=True, text=True
                )
                
                if result.returncode != 0:
                    print(f"nm still failed. Binary might be stripped or corrupted.")
                    return False
            
            self.symbols = self.parse_nm_output(result.stdout)
            print(f"Loaded {len(self.symbols)} symbols from {self.binary_path}")
            
            if len(self.symbols) == 0:
                print("Warning: No symbols found. Binary might be stripped.")
                return False
                
            return True
        except FileNotFoundError as e:
            print(f"nm command not found: {e}")
            return False
        except Exception as e:
            print(f"Unexpected error loading symbols: {e}")
            return False
    
    def get_base_address_from_maps(self, pid: int) -> Optional[int]:
        """Get the base address where the binary is loaded in memory"""
        try:
            import os
            binary_name = os.path.basename(self.binary_path)
            
            with open(f'/proc/{pid}/maps', 'r') as f:
                maps_content = f.read()
                
            # Print maps for debugging
            print(f"Searching for binary '{binary_name}' or path '{self.binary_path}' in memory maps...")
            
            for line in maps_content.split('\n'):
                if not line.strip():
                    continue
                    
                # Check for exact path match first
                if self.binary_path in line and 'r-xp' in line:
                    parts = line.split()
                    if len(parts) >= 6:
                        addr_range = parts[0]
                        start_addr = int(addr_range.split('-')[0], 16)
                        print(f"Found exact path match at 0x{start_addr:016x}")
                        return start_addr
                
                # Check for binary name match
                if binary_name in line and 'r-xp' in line:
                    parts = line.split()
                    if len(parts) >= 6:
                        addr_range = parts[0]
                        start_addr = int(addr_range.split('-')[0], 16)
                        print(f"Found binary name match at 0x{start_addr:016x}")
                        return start_addr
                        
                # Check for main executable (first r-xp region, often the main binary)
                if 'r-xp' in line and len(line.split()) >= 6:
                    # Skip library mappings that are clearly not main executable
                    if '/lib' not in line and '/usr/lib' not in line:
                        parts = line.split()
                        addr_range = parts[0]
                        start_addr = int(addr_range.split('-')[0], 16)
                        # Main executable usually starts at lower addresses
                        if start_addr < 0x10000000:  # Below 256MB
                            print(f"Using first executable region as base: 0x{start_addr:016x}")
                            print(f"  Region: {line.strip()}")
                            return start_addr
                            
            # Show available maps for debugging
            print("Available memory regions:")
            for line in maps_content.split('\n')[:10]:  # Show first 10 lines
                if line.strip():
                    print(f"  {line}")
                    
            return None
        except FileNotFoundError:
            print(f"Cannot access /proc/{pid}/maps")
            return None
    
    def find_symbols_in_region(self, region_start: int, region_end: int) -> List[Symbol]:
        """Find symbols that overlap with a memory region"""
        if self.base_address is None:
            return []
            
        matching_symbols = []
        for symbol in self.symbols:
            # Calculate actual memory address
            symbol_mem_start = self.base_address + symbol.address
            symbol_mem_end = symbol_mem_start + symbol.size
            
            # Check if symbol overlaps with region
            if (symbol_mem_start < region_end and symbol_mem_end > region_start):
                matching_symbols.append(symbol)
                
        return matching_symbols
    
    def get_symbol_resident_pages(self, symbol_start_addr: int, symbol_size: int, pid: int) -> tuple:
        """Get the number of resident pages for a symbol and sample some page info"""
        pagemap_path = f'/proc/{pid}/pagemap' if pid != 0 else '/proc/self/pagemap'
        
        try:
            with open(pagemap_path, 'rb') as f:
                resident_pages = 0
                total_pages = (symbol_size + self.page_size - 1) // self.page_size
                sample_pfns = []  # Store some sample physical frame numbers
                
                # Check each page in the symbol's memory range
                for page_offset in range(0, symbol_size, self.page_size):
                    vaddr = symbol_start_addr + page_offset
                    pagemap_offset = (vaddr // self.page_size) * 8
                    
                    try:
                        f.seek(pagemap_offset)
                        entry_data = f.read(8)
                        if len(entry_data) == 8:
                            entry = struct.unpack('<Q', entry_data)[0]
                            
                            # Check if page is present (bit 63)
                            if entry & (1 << 63):
                                resident_pages += 1
                                # Extract PFN (bits 0-54) for first few pages as samples
                                if len(sample_pfns) < 3:
                                    pfn = entry & ((1 << 55) - 1)
                                    sample_pfns.append(pfn)
                    except (OSError, IOError):
                        # Skip pages we can't read
                        continue
                        
                resident_kb = (resident_pages * self.page_size) // 1024
                return resident_pages, total_pages, resident_kb, sample_pfns
                
        except (OSError, PermissionError):
            # Can't access pagemap, return unknown
            return 0, 0, 0, []
        
        return 0, 0, 0, []
    
    def parse_smaps_output(self, smaps_output: str) -> List[MemRegion]:
        """Parse /proc/pid/smaps output"""
        regions = []
        current_region = None
        
        for line in smaps_output.split('\n'):
            if not line.strip():
                continue
                
            # Check if this is a memory region header
            if '-' in line and ' ' in line and len(line.split()) >= 5:
                parts = line.split()
                if len(parts) >= 5:
                    addr_range = parts[0]
                    perms = parts[1]
                    name = ' '.join(parts[5:]) if len(parts) > 5 else '[anonymous]'
                    
                    start, end = addr_range.split('-')
                    start_addr = int(start, 16)
                    end_addr = int(end, 16)
                    
                    current_region = {
                        'start': start_addr,
                        'end': end_addr, 
                        'perms': perms,
                        'name': name,
                        'rss': 0,
                        'pss': 0
                    }
            
            # Parse memory statistics
            elif current_region is not None:
                if line.startswith('Rss:'):
                    current_region['rss'] = int(line.split()[1])
                elif line.startswith('Pss:'):
                    current_region['pss'] = int(line.split()[1])
                    # End of region stats, save it
                    regions.append(MemRegion(**current_region))
                    current_region = None
                    
        return regions
    
    def analyze_process(self, pid: int) -> None:
        """Analyze memory usage of a process and correlate with symbols"""
        # Get base address
        self.base_address = self.get_base_address_from_maps(pid)
        if self.base_address is None:
            print(f"Could not determine base address for process {pid}")
            return
            
        print(f"Binary base address: 0x{self.base_address:016x}")
        
        # Get memory regions
        try:
            with open(f'/proc/{pid}/smaps', 'r') as f:
                smaps_content = f.read()
        except PermissionError:
            print(f"Permission denied accessing /proc/{pid}/smaps")
            return
        except FileNotFoundError:
            print(f"Process {pid} not found")
            return
            
        regions = self.parse_smaps_output(smaps_content)
        
        print(f"\nMemory regions with significant RSS and their symbols:")
        print("=" * 80)
        
        total_identified_size = 0
        
        for region in regions:
            if region.rss > 1024:  # Only show regions > 1MB RSS
                print(f"\nRegion: 0x{region.start:016x} - 0x{region.end:016x}")
                print(f"  Name: {region.name}")
                print(f"  Perms: {region.perms}")
                print(f"  Size: {(region.end - region.start) // 1024} KB")
                print(f"  RSS: {region.rss} KB")
                print(f"  PSS: {region.pss} KB")
                
                # Find symbols in this region
                symbols = self.find_symbols_in_region(region.start, region.end)
                
                if symbols:
                    # Filter symbols to only show those >= 100 KB
                    large_symbols = [s for s in symbols if s.size >= 100 * 1024]
                    
                    if large_symbols:
                        print(f"  Large symbols (>=100KB) in this region:")
                        total_symbol_size = 0
                        for symbol in large_symbols:
                            symbol_mem_addr = self.base_address + symbol.address
                            symbol_size_kb = symbol.size // 1024
                            
                            # Get physical page usage for this symbol
                            resident_pages, total_pages, resident_kb, sample_pfns = \
                                self.get_symbol_resident_pages(symbol_mem_addr, symbol.size, pid)
                            
                            print(f"    - {symbol.name}")
                            print(f"      Address: 0x{symbol_mem_addr:016x}")
                            print(f"      Size: {symbol_size_kb} KB ({symbol.size} bytes)")
                            print(f"      Type: {symbol.type}")
                            
                            if total_pages > 0:
                                resident_percent = (resident_pages * 100.0) / total_pages
                                print(f"      Physical: {resident_kb} KB ({resident_pages}/{total_pages} pages, {resident_percent:.1f}%)")
                                if sample_pfns:
                                    pfn_str = ', '.join([f"0x{pfn:x}" for pfn in sample_pfns[:3]])
                                    print(f"      Sample PFNs: {pfn_str}")
                            else:
                                print(f"      Physical: (cannot determine - insufficient permissions)")
                            
                            total_symbol_size += symbol_size_kb
                            
                        # Also count small symbols for total but don't display them
                        small_symbols_size = sum((s.size // 1024) for s in symbols if s.size < 100 * 1024)
                        total_symbol_size += small_symbols_size
                        
                        if small_symbols_size > 0:
                            print(f"    + {len(symbols) - len(large_symbols)} smaller symbols: {small_symbols_size} KB")
                    else:
                        # No large symbols, but still count total
                        total_symbol_size = sum((s.size // 1024) for s in symbols)
                        print(f"  No large symbols (>=100KB) in this region")
                        print(f"  {len(symbols)} smaller symbols total: {total_symbol_size} KB")
                        
                    print(f"  Total symbol virtual size: {total_symbol_size} KB")
                    total_identified_size += total_symbol_size
                    
                    if total_symbol_size > region.rss * 0.8:
                        print(f"  ✓ Symbols virtual size covers most of the region RSS")
                    else:
                        print(f"  ⚠ Symbols virtual size ({total_symbol_size} KB) vs region RSS ({region.rss} KB)")
                else:
                    print(f"  No symbols found in this region")
                    
        print(f"\n" + "=" * 80)
        print(f"Total virtual size of identified symbols: {total_identified_size} KB")
        
        # Show largest symbols overall (>=100KB only)
        print(f"\nLargest symbols in the binary (>=100KB):")
        print("-" * 60)
        large_symbols = [s for s in self.symbols if s.size >= 100 * 1024]
        sorted_symbols = sorted(large_symbols, key=lambda s: s.size, reverse=True)[:20]
        
        if sorted_symbols:
            for symbol in sorted_symbols:
                size_kb = symbol.size // 1024
                symbol_mem_addr = self.base_address + symbol.address
                print(f"  {symbol.name[:50]:<50} {size_kb:>8} KB  0x{symbol_mem_addr:016x}")
        else:
            print("  No symbols >= 100KB found")
            
        # Show summary of smaller symbols
        small_symbols = [s for s in self.symbols if s.size < 100 * 1024]
        if small_symbols:
            total_small_size = sum(s.size for s in small_symbols) // 1024
            print(f"\nSummary: {len(small_symbols)} symbols < 100KB totaling {total_small_size} KB")

def main():
    parser = argparse.ArgumentParser(description='Analyze memory usage with symbol information')
    parser.add_argument('binary', help='Path to the binary executable')
    parser.add_argument('pid', type=int, help='Process ID to analyze')
    
    args = parser.parse_args()
    
    analyzer = SymbolAnalyzer(args.binary)
    
    if not analyzer.load_symbols():
        print("Failed to load symbols")
        sys.exit(1)
        
    analyzer.analyze_process(args.pid)

if __name__ == '__main__':
    main()
