#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <stdint.h>
#include <time.h>
#include <stddef.h>

#define MAX_REGIONS 256
//#define DEBUG
#define PAGE_SAMPLING_INTERVAL 16  // Only check every 16th page (legacy method)

#if __SIZEOF_POINTER__ == 8
#define ADDRESS_SPACE_END 0xFFFFFFFFFFFFFFFF
#else
#define ADDRESS_SPACE_END 0xFFFFFFFF
#endif

#define LINE_FORMAT_REGULAR  "| 0x%016lx - 0x%016lx | %-4s | %-30s | %-8lu | %-8lu | %-8lu | %-8lu |\n"

typedef struct {
    int status[3];
    unsigned long start;
    unsigned long end;
    char perms[5];
    char name[256];
    unsigned long inode;
    char dev[12];
    // Memory statistics from smaps (in KB)
    unsigned long rss;        // Resident Set Size (physical memory)
    unsigned long pss;        // Proportional Set Size (shared memory divided by # of processes)
    unsigned long size;       // Virtual memory size
    unsigned long private_clean;
    unsigned long private_dirty;
    unsigned long shared_clean;
    unsigned long shared_dirty;
    unsigned long swap;       // Swapped memory
} MemRegion;

typedef struct {
	MemRegion regions[MAX_REGIONS];
	int region_count;
} MemMap;


static void format_region_name(const char *src, char *dst, size_t maxlen) {
    size_t len = strlen(src);
    if (len <= maxlen) {
        strncpy(dst, src, maxlen);
        dst[maxlen] = '\0';
    } else {
        // Copy '...' and the last (maxlen-3) characters
        strcpy(dst, "...");
        strncpy(dst + 3, src + len - (maxlen - 3), maxlen - 3);
        dst[maxlen] = '\0';
    }
}

// Helper to get PFN from /proc/self/pagemap or /proc/<pid>/pagemap (legacy method)
unsigned long get_pfn(unsigned long vaddr, int pid) {
    char pagemap_path[64];
    if (pid == 0) {
        strcpy(pagemap_path, "/proc/self/pagemap");
    } else {
        snprintf(pagemap_path, sizeof(pagemap_path), "/proc/%d/pagemap", pid);
    }
    
    FILE *f = fopen(pagemap_path, "rb");
    if (!f) return 0;
    unsigned long offset = (vaddr / sysconf(_SC_PAGESIZE)) * 8;
    if (fseek(f, offset, SEEK_SET) != 0) {
        fclose(f);
        return 0;
    }
    uint64_t entry = 0;
    if (fread(&entry, sizeof(entry), 1, f) != 1) {
        fclose(f);
        return 0;
    }
    fclose(f);
    if (!(entry & (1ULL << 63))) // page not present
        return 0;
    return entry & ((1ULL << 55) - 1); // bits 0-54 are PFN
}

// Parse memory statistics from a single smaps entry
void parse_smaps_entry(MemRegion *region, FILE *fp) {
    char line[256];
    
    // Initialize memory stats
    region->rss = 0;
    region->pss = 0;
    region->size = 0;
    region->private_clean = 0;
    region->private_dirty = 0;
    region->shared_clean = 0;
    region->shared_dirty = 0;
    region->swap = 0;
    
    // Calculate size from address range
    region->size = (region->end - region->start) / 1024; // Convert to KB
    
    // Read memory statistics
    while (fgets(line, sizeof(line), fp)) {
        // Stop when we hit the next memory region (starts with address range)
        if (strstr(line, "-") && strstr(line, " ")) {
            // Put this line back by seeking back
            fseek(fp, -strlen(line), SEEK_CUR);
            break;
        }
        
        unsigned long value;
        if (sscanf(line, "Rss: %lu kB", &value) == 1) {
            region->rss = value;
        } else if (sscanf(line, "Pss: %lu kB", &value) == 1) {
            region->pss = value;
        } else if (sscanf(line, "Private_Clean: %lu kB", &value) == 1) {
            region->private_clean = value;
        } else if (sscanf(line, "Private_Dirty: %lu kB", &value) == 1) {
            region->private_dirty = value;
        } else if (sscanf(line, "Shared_Clean: %lu kB", &value) == 1) {
            region->shared_clean = value;
        } else if (sscanf(line, "Shared_Dirty: %lu kB", &value) == 1) {
            region->shared_dirty = value;
        } else if (sscanf(line, "Swap: %lu kB", &value) == 1) {
            region->swap = value;
        }
    }
}

unsigned long count_mapped_pages(unsigned long start, unsigned long end, int pid) {
    unsigned long count = 0;
    unsigned long total_pages = 0;
    unsigned long page_size = sysconf(_SC_PAGESIZE);
    unsigned long region_size = end - start;
    unsigned long total_possible_pages = region_size / page_size;
    
    // For very small regions, check every page
    if (total_possible_pages <= PAGE_SAMPLING_INTERVAL * 2) {
        for (unsigned long addr = start; addr < end; addr += page_size) {
            if (get_pfn(addr, pid) != 0) {
                count++;
            }
        }
        return count;
    }
    
    // For larger regions, use sampling
    unsigned long sampled_pages = 0;
    for (unsigned long addr = start; addr < end; addr += (page_size * PAGE_SAMPLING_INTERVAL)) {
        if (get_pfn(addr, pid) != 0) {
            count++;
        }
        sampled_pages++;
    }
    
    // Extrapolate the result
    total_pages = (count * total_possible_pages) / sampled_pages;
    
    return total_pages;
}

// Fast parsing using /proc/pid/smaps - gets both mapping info AND memory stats in one pass
void parse_proc_smaps(MemMap *m, int pid) {
    char smaps_path[64];
    if (pid == 0) {
        strcpy(smaps_path, "/proc/self/smaps");
    } else {
        snprintf(smaps_path, sizeof(smaps_path), "/proc/%d/smaps", pid);
    }
    
	FILE *fp = fopen(smaps_path, "r");
	if (!fp) {
		perror("Failed to open smaps file");
		exit(EXIT_FAILURE);
	}

	MemRegion *region = malloc(sizeof(MemRegion));
	unsigned long prev_end = 0;
	char line[512];
	
	while (fgets(line, sizeof(line), fp)) {
		char perms[5], dev[12], mapname[256] = "";
		unsigned long offset, inode;

		// Parse the memory region header line
		if (sscanf(line, "%lx-%lx %4s %lx %11s %lu %255[^\n]s",
                   &(region->start), &(region->end), perms, &offset, dev, &inode, mapname) >= 6) {
            
            // Fill in the basic region info
            strncpy(region->perms, perms, 4);
            region->perms[4] = '\0';
            strncpy(region->name, mapname, 255);
            region->name[255] = '\0';
            region->inode = inode;
            strncpy(region->dev, dev, 11);
            region->dev[11] = '\0';
            memset(region->status, 0, sizeof(region->status));

            // Parse the memory statistics for this region
            parse_smaps_entry(region, fp);

			// Add unmapped regions before first region
			if (m->region_count == 0 && region->start > 0) {
				m->regions[m->region_count].start = 0;
				m->regions[m->region_count].end = region->start;
				strcpy(m->regions[m->region_count].perms, "----");
				strcpy(m->regions[m->region_count].name, "[unmapped]");
				// Zero out memory stats for unmapped regions
				memset(&m->regions[m->region_count].rss, 0, 
				       sizeof(MemRegion) - offsetof(MemRegion, rss));
				m->region_count++;
			}

			// Add unmapped regions between mapped regions
			if (prev_end != 0 && region->start > prev_end) {
				m->regions[m->region_count].start = prev_end;
				m->regions[m->region_count].end = region->start;
				strcpy(m->regions[m->region_count].perms, "----");
				strcpy(m->regions[m->region_count].name, "[unmapped]");
				// Zero out memory stats for unmapped regions
				memset(&m->regions[m->region_count].rss, 0, 
				       sizeof(MemRegion) - offsetof(MemRegion, rss));
				m->region_count++;
			}

			// Copy the parsed region
			memcpy(&(m->regions[m->region_count++]), region, sizeof(MemRegion));
			prev_end = region->end;

#ifdef DEBUG
			printf("%lx-%lx %s %s RSS:%lu PSS:%lu\n", 
					region->start, region->end, region->perms, region->name,
					region->rss, region->pss);
#endif
		}
	}
	
	fclose(fp);
	free(region);

	// Add final unmapped region if needed
	if (prev_end < ADDRESS_SPACE_END) {
		m->regions[m->region_count].start = prev_end;
		m->regions[m->region_count].end = ADDRESS_SPACE_END;
		strcpy(m->regions[m->region_count].perms, "----");
		strcpy(m->regions[m->region_count].name, "[unmapped]");
		// Zero out memory stats for unmapped regions
		memset(&m->regions[m->region_count].rss, 0, 
		       sizeof(MemRegion) - offsetof(MemRegion, rss));
		m->region_count++;
	}
}

// Legacy function for compatibility (now just calls smaps version)
void parse_proc_maps(MemMap *m, int pid) {
    parse_proc_smaps(m, pid);
}

void print_memory_map(MemMap *m, int pid) {
    printf("Memory Layout (Process %d):\n", pid == 0 ? getpid() : pid);
    printf("+-----------------------------------------+------+--------------------------------+----------+----------+----------+----------+\n");
    printf("| Memory Region                           | Perms| Content                        | Size(KB) | RSS(KB)  | PSS(KB)  | Swap(KB) |\n");
    printf("+-----------------------------------------+------+--------------------------------+----------+----------+----------+----------+\n");
    
    unsigned long total_size = 0, total_rss = 0, total_pss = 0, total_swap = 0;
    
    for (int i = 0; i < m->region_count; i++) {
        char content_str[31];
        if (m->regions[i].name[0])
            format_region_name(m->regions[i].name, content_str, 30);
        else
            strncpy(content_str, "[anonymous]", 31);

        printf(
            LINE_FORMAT_REGULAR,
            m->regions[i].start, m->regions[i].end, m->regions[i].perms,
            content_str,
            m->regions[i].size,
            m->regions[i].rss,
            m->regions[i].pss,
            m->regions[i].swap
        );
        
        // Only count mapped regions for totals (not unmapped gaps)
        if (strcmp(m->regions[i].perms, "----") != 0) {
            total_size += m->regions[i].size;
            total_rss += m->regions[i].rss;
            total_pss += m->regions[i].pss;
            total_swap += m->regions[i].swap;
        }
    }
    printf("+-----------------------------------------+------+--------------------------------+----------+----------+----------+----------+\n");
    printf("| %-39s | %-4s | %-30s | %-8lu | %-8lu | %-8lu | %-8lu |\n",
           "TOTAL (mapped regions only)", "    ", " ", 
           total_size, total_rss, total_pss, total_swap);
    printf("+-----------------------------------------+------+--------------------------------+----------+----------+----------+----------+\n");
    
    // Print summary
    printf("\nSummary:\n");
    printf("  Virtual Memory (mapped): %lu KB (%.1f MB)\n", total_size, total_size / 1024.0);
    printf("  Physical Memory (RSS):   %lu KB (%.1f MB)\n", total_rss, total_rss / 1024.0);
    printf("  Proportional Set (PSS):  %lu KB (%.1f MB)\n", total_pss, total_pss / 1024.0);
    printf("  Swapped Memory:          %lu KB (%.1f MB)\n", total_swap, total_swap / 1024.0);
    printf("  Memory Efficiency:       %.1f%% (RSS/Virtual)\n", 
           total_size > 0 ? (total_rss * 100.0) / total_size : 0.0);
}

int main(int argc, char *argv[]) {
	MemMap *m;
	int pid = 0; // Default to self

	// Parse command line arguments
	if (argc > 2) {
		fprintf(stderr, "Usage: %s [PID]\n", argv[0]);
		return EXIT_FAILURE;
	}

	if (argc == 2) {
		pid = atoi(argv[1]);
		if (pid <= 0) {
			fprintf(stderr, "Invalid PID: %s\n", argv[1]);
			return EXIT_FAILURE;
		}
	}

	// Time the parsing operation
	struct timespec start, end;
	clock_gettime(CLOCK_MONOTONIC, &start);

	m = malloc(sizeof(MemMap));
	memset(m, 0, sizeof(MemMap));
 	parse_proc_smaps(m, pid);  // Use the fast smaps version directly
	
	clock_gettime(CLOCK_MONOTONIC, &end);
	double elapsed = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1e9;
	
	print_memory_map(m, pid);
	
	printf("\nPerformance: Parsed %d memory regions in %.3f seconds\n", 
	       m->region_count, elapsed);

	free(m);
	return 0;
}

