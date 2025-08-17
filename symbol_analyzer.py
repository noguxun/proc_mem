#!/usr/bin/env python3
"""
Symbol-based memory analysis tool
Correlates memory regions with binary symbols to identify what's consuming memory
"""

import sys
import re
import subprocess
import argparse
from collections import namedtuple
from typing import List, Dict, Optional

Symbol = namedtuple('Symbol', ['address', 'size', 'type', 'name'])
MemRegion = namedtuple('MemRegion', ['start', 'end', 'perms', 'name', 'rss', 'pss'])

class SymbolAnalyzer:
    def __init__(self, binary_path: str):
        self.binary_path = binary_path
        self.symbols = []
        self.base_address = None
        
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
            result = subprocess.run(
                ['nm', '-S', '--size-sort', '-C', self.binary_path],
                capture_output=True, text=True, check=True
            )
            self.symbols = self.parse_nm_output(result.stdout)
            print(f"Loaded {len(self.symbols)} symbols from {self.binary_path}")
            return True
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print(f"Error loading symbols: {e}")
            return False
    
    def get_base_address_from_maps(self, pid: int) -> Optional[int]:
        """Get the base address where the binary is loaded in memory"""
        try:
            with open(f'/proc/{pid}/maps', 'r') as f:
                for line in f:
                    if self.binary_path in line or line.strip().endswith('(deleted)'):
                        # Parse the memory map line
                        parts = line.split()
                        if len(parts) >= 6 and 'r-xp' in parts[1]:  # Executable section
                            addr_range = parts[0]
                            start_addr = int(addr_range.split('-')[0], 16)
                            return start_addr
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
        
        total_identified_rss = 0
        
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
                    print(f"  Symbols in this region:")
                    region_symbol_rss = 0
                    for symbol in symbols:
                        symbol_mem_addr = self.base_address + symbol.address
                        symbol_size_kb = symbol.size // 1024
                        print(f"    - {symbol.name}")
                        print(f"      Address: 0x{symbol_mem_addr:016x}")
                        print(f"      Size: {symbol_size_kb} KB ({symbol.size} bytes)")
                        print(f"      Type: {symbol.type}")
                        region_symbol_rss += symbol_size_kb
                        
                    print(f"  Total symbol size: {region_symbol_rss} KB")
                    total_identified_rss += region_symbol_rss
                    
                    if region_symbol_rss > region.rss * 0.8:
                        print(f"  ✓ Symbols account for most RSS in this region")
                    else:
                        print(f"  ⚠ Symbols only account for {region_symbol_rss/region.rss*100:.1f}% of RSS")
                else:
                    print(f"  No symbols found in this region")
                    
        print(f"\n" + "=" * 80)
        print(f"Total RSS explained by symbols: {total_identified_rss} KB")
        
        # Show largest symbols overall
        print(f"\nLargest symbols in the binary:")
        print("-" * 60)
        sorted_symbols = sorted(self.symbols, key=lambda s: s.size, reverse=True)[:20]
        for symbol in sorted_symbols:
            size_kb = symbol.size // 1024
            if size_kb > 0:  # Only show symbols > 1KB
                symbol_mem_addr = self.base_address + symbol.address
                print(f"  {symbol.name[:50]:<50} {size_kb:>8} KB  0x{symbol_mem_addr:016x}")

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
