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
MIN_REGION_RSS_KB = 1024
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
class MemRegion:
    start: int
    end: int
    perms: str
    name: str
    rss: int
    pss: int
    
    @property
    def size_kb(self) -> int:
        return (self.end - self.start) // 1024
    
    @property
    def is_significant(self) -> bool:
        return self.rss > MIN_REGION_RSS_KB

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
        
        regions = self._load_memory_regions(pid)
        if not regions:
            return
        
        self._analyze_regions(regions, pid)
        self._show_symbol_summary()
    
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
            maps_content = self._read_proc_file(f'/proc/{pid}/maps')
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
    
    def _load_memory_regions(self, pid: int) -> List[MemRegion]:
        """Load memory regions from /proc/pid/smaps"""
        try:
            smaps_content = self._read_proc_file(f'/proc/{pid}/smaps')
            return self._parse_smaps(smaps_content)
        except PermissionError:
            print(f"Permission denied accessing /proc/{pid}/smaps")
            return []
        except FileNotFoundError:
            print(f"Process {pid} not found")
            return []
    
    def _read_proc_file(self, filepath: str) -> str:
        """Read a proc file and return its content"""
        with open(filepath, 'r') as f:
            return f.read()
    
    def _parse_smaps(self, smaps_content: str) -> List[MemRegion]:
        """Parse /proc/pid/smaps content into MemRegion objects"""
        regions = []
        current_region = None
        
        for line in smaps_content.split('\n'):
            if not line.strip():
                continue
            
            # Memory region header line
            if '-' in line and ' ' in line and len(line.split()) >= 5:
                current_region = self._parse_region_header(line)
            
            # Memory statistics lines
            elif current_region is not None:
                if line.startswith('Rss:'):
                    current_region['rss'] = int(line.split()[1])
                elif line.startswith('Pss:'):
                    current_region['pss'] = int(line.split()[1])
                    regions.append(MemRegion(**current_region))
                    current_region = None
        
        return regions
    
    def _parse_region_header(self, line: str) -> dict:
        """Parse a memory region header line"""
        parts = line.split()
        addr_range = parts[0]
        perms = parts[1]
        name = ' '.join(parts[5:]) if len(parts) > 5 else '[anonymous]'
        
        start, end = addr_range.split('-')
        return {
            'start': int(start, 16),
            'end': int(end, 16),
            'perms': perms,
            'name': name,
            'rss': 0,
            'pss': 0
        }
    
    def _analyze_regions(self, regions: List[MemRegion], pid: int) -> None:
        """Analyze significant memory regions"""
        print(f"\nMemory regions with significant RSS and their symbols:")
        print("=" * 80)
        
        for region in regions:
            if region.is_significant:
                self._analyze_single_region(region, pid)
    
    def _analyze_single_region(self, region: MemRegion, pid: int) -> None:
        """Analyze a single memory region"""
        print(f"\nRegion: 0x{region.start:016x} - 0x{region.end:016x}")
        print(f"  Name: {region.name}")
        print(f"  Perms: {region.perms}")
        print(f"  Size: {region.size_kb} KB")
        print(f"  RSS: {region.rss} KB")
        print(f"  PSS: {region.pss} KB")
        
        symbols = self._find_symbols_in_region(region)
        self._show_region_symbols(symbols, pid, region)
    
    def _find_symbols_in_region(self, region: MemRegion) -> List[Symbol]:
        """Find symbols that overlap with a memory region"""
        if self.base_address is None:
            return []
        
        matching_symbols = []
        for symbol in self.symbols:
            symbol_start = self.base_address + symbol.address
            symbol_end = symbol_start + symbol.size
            
            if symbol_start < region.end and symbol_end > region.start:
                matching_symbols.append(symbol)
        
        return matching_symbols
    
    def _show_region_symbols(self, symbols: List[Symbol], pid: int, region: MemRegion) -> None:
        """Display symbols found in a region"""
        if not symbols:
            print("  No symbols found in this region")
            return
        
        large_symbols = [s for s in symbols if s.is_large]
        small_symbols = [s for s in symbols if not s.is_large]
        
        if large_symbols:
            print(f"  Large symbols (>={MIN_SYMBOL_SIZE_KB}KB) in this region:")
            for symbol in large_symbols:
                self._show_symbol_details(symbol, pid)
        
        if small_symbols:
            small_size_kb = sum(s.size_kb for s in small_symbols)
            if large_symbols:
                print(f"    + {len(small_symbols)} smaller symbols: {small_size_kb} KB")
            else:
                print(f"  No large symbols (>={MIN_SYMBOL_SIZE_KB}KB) in this region")
                print(f"  {len(small_symbols)} smaller symbols total: {small_size_kb} KB")
        
        # Show coverage analysis
        total_size_kb = sum(s.size_kb for s in symbols)
        print(f"  Total symbol virtual size: {total_size_kb} KB")
        
        if total_size_kb > region.rss * 0.8:
            print("  ✓ Symbols virtual size covers most of the region RSS")
        else:
            print(f"  ⚠ Symbols virtual size ({total_size_kb} KB) vs region RSS ({region.rss} KB)")
    
    def _show_symbol_details(self, symbol: Symbol, pid: int) -> None:
        """Show detailed information about a symbol"""
        symbol_addr = self.base_address + symbol.address
        
        print(f"    - {symbol.name}")
        print(f"      Address: 0x{symbol_addr:016x}")
        print(f"      Size: {symbol.size_kb} KB ({symbol.size} bytes)")
        print(f"      Type: {symbol.symbol_type}")
        
        # Get physical page information
        page_info = self._get_physical_page_info(symbol_addr, symbol.size, pid)
        self._show_physical_info(page_info)
    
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
    
    def _show_physical_info(self, page_info: PhysicalPageInfo) -> None:
        """Display physical page information"""
        if page_info.total_pages > 0:
            print(f"      Physical: {page_info.resident_kb} KB "
                  f"({page_info.resident_pages}/{page_info.total_pages} pages, "
                  f"{page_info.residency_percent:.1f}%)")
            
            if page_info.sample_pfns:
                pfn_str = ', '.join([f"0x{pfn:x}" for pfn in page_info.sample_pfns])
                print(f"      Sample PFNs: {pfn_str}")
        else:
            print("      Physical: (cannot determine - insufficient permissions)")
    
    def _show_symbol_summary(self) -> None:
        """Show summary of largest symbols"""
        print(f"\nLargest symbols in the binary (>={MIN_SYMBOL_SIZE_KB}KB):")
        print("-" * 60)
        
        large_symbols = [s for s in self.symbols if s.is_large]
        sorted_symbols = sorted(large_symbols, key=lambda s: s.size, reverse=True)[:20]
        
        if sorted_symbols:
            for symbol in sorted_symbols:
                symbol_addr = self.base_address + symbol.address
                print(f"  {symbol.name[:50]:<50} {symbol.size_kb:>8} KB  0x{symbol_addr:016x}")
        else:
            print(f"  No symbols >= {MIN_SYMBOL_SIZE_KB}KB found")
        
        # Show small symbols summary
        small_symbols = [s for s in self.symbols if not s.is_large]
        if small_symbols:
            total_small_kb = sum(s.size_kb for s in small_symbols)
            print(f"\nSummary: {len(small_symbols)} symbols < {MIN_SYMBOL_SIZE_KB}KB "
                  f"totaling {total_small_kb} KB")

def main():
    """Main entry point"""
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <binary_path> <pid>")
        sys.exit(1)
    
    binary_path = sys.argv[1]
    try:
        pid = int(sys.argv[2])
    except ValueError:
        print(f"Error: Invalid PID '{sys.argv[2]}'")
        sys.exit(1)
    
    analyzer = SymbolAnalyzer(binary_path)
    
    if not analyzer.load_symbols():
        print("Failed to load symbols")
        sys.exit(1)
    
    analyzer.analyze_process(pid)

if __name__ == '__main__':
    main()
