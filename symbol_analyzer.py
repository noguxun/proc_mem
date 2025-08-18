#!/usr/bin/env python3
"""
Symbol-based memory analysis tool
Correlates memory regions with binary symbols to identify what's consuming memory
"""

import os
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

# Constants
MIN_SYMBOL_SIZE_KB = 100
MAX_SAMPLE_PFNS = 3
MAIN_EXEC_MAX_ADDR = 0x10000000  # 256MB
PAGEMAP_ENTRY_SIZE = 8
PAGE_PRESENT_BIT = 63
PFN_MASK = (1 << 55) - 1

@dataclass
class Symbol:
    address: int
    size: int
    symbol_type: str
    name: str
    
    @property
    def size_kb(self) -> int:
        return self.size // 1024
    
    @property
    def is_large(self) -> bool:
        return self.size >= MIN_SYMBOL_SIZE_KB * 1024



@dataclass
class PhysicalPageInfo:
    resident_pages: int
    total_pages: int
    resident_kb: int
    sample_pfns: List[int]
    
    @property
    def residency_percent(self) -> float:
        return (self.resident_pages * 100.0) / self.total_pages if self.total_pages > 0 else 0.0

class SymbolAnalyzer:
    def __init__(self, binary_path: str):
        self.binary_path = binary_path
        self.symbols: List[Symbol] = []
        self.base_address: Optional[int] = None
        self.page_size = os.sysconf(os.sysconf_names['SC_PAGESIZE'])
    
    def load_symbols(self) -> bool:
        """Load symbols from binary using nm"""
        if not Path(self.binary_path).exists():
            print(f"Error: Binary {self.binary_path} not found")
            return False
        
        # Try with C++ demangling first, then without
        for use_demangling in [True, False]:
            cmd = ['nm', '-S', '--size-sort']
            if use_demangling:
                cmd.append('-C')
            cmd.append(self.binary_path)
            
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                self.symbols = self._parse_nm_output(result.stdout)
                print(f"Loaded {len(self.symbols)} symbols from {self.binary_path}")
                return len(self.symbols) > 0
            elif not use_demangling:
                print(f"nm failed: {result.stderr}")
                return False
            else:
                print("Trying without C++ demangling...")
        
        return False
    
    def _parse_nm_output(self, nm_output: str) -> List[Symbol]:
        """Parse nm output into Symbol objects"""
        symbols = []
        for line in nm_output.strip().split('\n'):
            if not line.strip():
                continue
            
            parts = line.split()
            if len(parts) >= 4:
                try:
                    address = int(parts[0], 16)
                    size = int(parts[1], 16)
                    symbol_type = parts[2]
                    name = ' '.join(parts[3:])
                    symbols.append(Symbol(address, size, symbol_type, name))
                except ValueError:
                    continue
        return symbols
    
    def analyze_process(self, pid: int) -> None:
        """Main analysis entry point"""
        if not self._setup_analysis(pid):
            return
        
        self._analyze_large_symbols(pid)
    
    def _setup_analysis(self, pid: int) -> bool:
        """Setup analysis by finding base address"""
        self.base_address = self._find_base_address(pid)
        if self.base_address is None:
            print(f"Could not determine base address for process {pid}")
            return False
        
        print(f"Binary base address: 0x{self.base_address:016x}")
        return True
    
    def _find_base_address(self, pid: int) -> Optional[int]:
        """Find where the binary is loaded in memory"""
        try:
            with open(f'/proc/{pid}/maps', 'r') as f:
                maps_content = f.read()
            binary_name = Path(self.binary_path).name
            
            print(f"Searching for binary '{binary_name}' in memory maps...")
            
            # Try exact path match first
            for line in maps_content.split('\n'):
                if self.binary_path in line and 'r-xp' in line:
                    return self._extract_start_address(line, "exact path match")
            
            # Try binary name match
            for line in maps_content.split('\n'):
                if binary_name in line and 'r-xp' in line:
                    return self._extract_start_address(line, "binary name match")
            
            # Try first main executable region
            for line in maps_content.split('\n'):
                if ('r-xp' in line and '/lib' not in line and '/usr/lib' not in line 
                    and len(line.split()) >= 6):
                    addr = self._extract_start_address(line, None)
                    if addr and addr < MAIN_EXEC_MAX_ADDR:
                        print(f"Using first executable region as base: 0x{addr:016x}")
                        return addr
            
            self._show_available_maps(maps_content)
            return None
            
        except Exception as e:
            print(f"Cannot access /proc/{pid}/maps: {e}")
            return None
    
    def _extract_start_address(self, map_line: str, match_type: Optional[str]) -> Optional[int]:
        """Extract start address from a memory map line"""
        parts = map_line.split()
        if len(parts) >= 6:
            addr_range = parts[0]
            start_addr = int(addr_range.split('-')[0], 16)
            if match_type:
                print(f"Found {match_type} at 0x{start_addr:016x}")
            return start_addr
        return None
    
    def _show_available_maps(self, maps_content: str) -> None:
        """Show first few memory map lines for debugging"""
        print("Available memory regions:")
        for line in maps_content.split('\n')[:10]:
            if line.strip():
                print(f"  {line}")
    

    
    def _analyze_large_symbols(self, pid: int) -> None:
        """Analyze large symbols and their physical memory usage"""
        large_symbols = [s for s in self.symbols if s.is_large]
        
        if not large_symbols:
            print(f"No symbols >= {MIN_SYMBOL_SIZE_KB}KB found")
            return
        
        print(f"Large symbols (>= {MIN_SYMBOL_SIZE_KB}KB) with physical memory usage:")
        print("=" * 100)
        print(f"{'Symbol Name':<40} {'Virtual Addr':<18} {'Size (KB)':<10} {'Physical Pages':<15} {'Resident %':<12}")
        print("-" * 100)
        
        # Sort symbols by size (largest first)
        sorted_symbols = sorted(large_symbols, key=lambda s: s.size, reverse=True)
        
        for symbol in sorted_symbols:
            symbol_addr = self.base_address + symbol.address
            page_info = self._get_physical_page_info(symbol_addr, symbol.size, pid)
            
            # Format symbol name (truncate if too long)
            name = symbol.name[:38] + ".." if len(symbol.name) > 40 else symbol.name
            
            print(f"{name:<40} 0x{symbol_addr:016x} {symbol.size_kb:<10} "
                  f"{page_info.resident_pages:<15} {page_info.residency_percent:<11.1f}%")
        
        print("-" * 100)
    
    def _get_physical_page_info(self, start_addr: int, size: int, pid: int) -> PhysicalPageInfo:
        """Get physical page information for a memory range"""
        pagemap_path = f'/proc/{pid}/pagemap' if pid != 0 else '/proc/self/pagemap'
        
        try:
            with open(pagemap_path, 'rb') as f:
                return self._analyze_pages(f, start_addr, size)
        except (OSError, PermissionError):
            return PhysicalPageInfo(0, 0, 0, [])
    
    def _analyze_pages(self, pagemap_file, start_addr: int, size: int) -> PhysicalPageInfo:
        """Analyze pages in a memory range"""
        resident_pages = 0
        total_pages = (size + self.page_size - 1) // self.page_size
        sample_pfns = []
        
        for page_offset in range(0, size, self.page_size):
            vaddr = start_addr + page_offset
            pagemap_offset = (vaddr // self.page_size) * PAGEMAP_ENTRY_SIZE
            
            try:
                pagemap_file.seek(pagemap_offset)
                entry_data = pagemap_file.read(PAGEMAP_ENTRY_SIZE)
                
                if len(entry_data) == PAGEMAP_ENTRY_SIZE:
                    entry = struct.unpack('<Q', entry_data)[0]
                    
                    if entry & (1 << PAGE_PRESENT_BIT):  # Page present
                        resident_pages += 1
                        if len(sample_pfns) < MAX_SAMPLE_PFNS:
                            pfn = entry & PFN_MASK
                            sample_pfns.append(pfn)
            except (OSError, IOError):
                continue
        
        resident_kb = (resident_pages * self.page_size) // 1024
        return PhysicalPageInfo(resident_pages, total_pages, resident_kb, sample_pfns)
    


def main():
    """Main entry point"""
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <pid>")
        print("Example: ./symbol_analyzer.py 1234")
        sys.exit(1)
    
    try:
        pid = int(sys.argv[1])
    except ValueError:
        print(f"Error: Invalid PID '{sys.argv[1]}'")
        sys.exit(1)
    
    # Get binary path from /proc/pid/exe
    try:
        binary_path = os.readlink(f'/proc/{pid}/exe')
        print(f"Analyzing process {pid}: {binary_path}")
    except OSError as e:
        print(f"Error: Cannot access /proc/{pid}/exe: {e}")
        print("Make sure the process exists and you have sufficient permissions")
        sys.exit(1)
    
    analyzer = SymbolAnalyzer(binary_path)
    
    if not analyzer.load_symbols():
        print("Failed to load symbols")
        sys.exit(1)
    
    analyzer.analyze_process(pid)

if __name__ == '__main__':
    main()
