package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ===================== Constants =====================

const (
	pollInterval = 5 * time.Second
	cpuSampleMs  = 500
)

// ANSI color codes
const (
	colorReset  = "\033[0m"
	colorBold   = "\033[1m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorCyan   = "\033[36m"
	colorDim    = "\033[2m"
)

// ===================== Data Types =====================

// ProcessInfo holds resource usage information for a single process.
type ProcessInfo struct {
	PID     int
	Name    string
	CmdLine string
	CPU     float64 // CPU usage percentage (current interval)
	MemPct  float64 // Memory usage percentage
	MemRSS  uint64  // Resident set size in KB
}

// SortKey represents the field used for sorting results.
type SortKey int

const (
	SortByCPU SortKey = iota
	SortByMem
	SortByRSS
)

func (s SortKey) String() string {
	switch s {
	case SortByCPU:
		return "CPU"
	case SortByMem:
		return "MEM%"
	case SortByRSS:
		return "RSS"
	default:
		return "CPU"
	}
}

// ===================== Utility Functions =====================

// formatRSS converts KB to a human-readable string.
func formatRSS(kb uint64) string {
	if kb >= 1024*1024 {
		return fmt.Sprintf("%.1f GB", float64(kb)/(1024*1024))
	}
	if kb >= 1024 {
		return fmt.Sprintf("%.1f MB", float64(kb)/1024)
	}
	return fmt.Sprintf("%d KB", kb)
}

// cpuColor returns the ANSI color for a CPU percentage value.
func cpuColor(cpu float64) string {
	if cpu >= 80 {
		return colorRed
	}
	if cpu >= 30 {
		return colorYellow
	}
	return colorGreen
}

// memColor returns the ANSI color for a memory percentage value.
func memColor(mem float64) string {
	if mem >= 50 {
		return colorRed
	}
	if mem >= 20 {
		return colorYellow
	}
	return colorGreen
}

// containsIgnoreCase checks if s contains substr (case-insensitive).
func containsIgnoreCase(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}

// ===================== Process Scanning =====================

// getProcessStats reads all running processes via `ps` and returns a map keyed by PID.
// On Linux, it also attempts to read /proc/[pid]/cmdline for richer command info.
func getProcessStats() (map[int]*ProcessInfo, error) {
	cmd := exec.Command("ps", "aux")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("ps aux failed: %w", err)
	}

	stats := make(map[int]*ProcessInfo)
	scanner := bufio.NewScanner(strings.NewReader(string(output)))

	// Skip the header line
	scanner.Scan()

	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 11 {
			continue
		}

		pid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}

		cpuPct, _ := strconv.ParseFloat(fields[2], 64)
		memPct, _ := strconv.ParseFloat(fields[3], 64)
		rss, _ := strconv.ParseUint(fields[5], 10, 64)

		// fields[10:] is the full command with arguments
		fullCmd := strings.Join(fields[10:], " ")

		// Extract process name (basename of the command)
		name := fields[10]
		if idx := strings.LastIndex(name, "/"); idx >= 0 {
			name = name[idx+1:]
		}
		// Strip leading dashes (login shells like -bash)
		name = strings.TrimLeft(name, "-")
		// Strip trailing colon (kernel threads like [kworker/0:0]:)
		name = strings.TrimRight(name, ":")

		info := &ProcessInfo{
			PID:     pid,
			Name:    name,
			CmdLine: fullCmd,
			CPU:     cpuPct,
			MemPct:  memPct,
			MemRSS:  rss,
		}

		// On Linux, try to enrich with /proc/[pid]/cmdline
		if runtime.GOOS == "linux" {
			if cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
				cl := strings.ReplaceAll(string(cmdline), "\x00", " ")
				cl = strings.TrimSpace(cl)
				if cl != "" {
					info.CmdLine = cl
				}
			}
		}

		stats[pid] = info
	}

	return stats, nil
}

// filterByServices filters the process map to only include processes matching
// any of the given service names (case-insensitive substring match on name and cmdline).
func filterByServices(stats map[int]*ProcessInfo, services []string) []ProcessInfo {
	seen := make(map[int]bool)
	var result []ProcessInfo

	for pid, info := range stats {
		for _, svc := range services {
			if containsIgnoreCase(info.Name, svc) || containsIgnoreCase(info.CmdLine, svc) {
				if !seen[pid] {
					seen[pid] = true
					result = append(result, *info)
				}
				break
			}
		}
	}

	return result
}

// ===================== CPU Measurement =====================

// measureCPU calculates per-process CPU usage by sampling CPU time over a short
// interval. It takes two snapshots of /proc/[pid]/stat (Linux) or falls back to
// `ps` pcpu delta. Returns a map of PID -> CPU%.
func measureCPU(pids []int) map[int]float64 {
	cpuMap := make(map[int]float64)

	if runtime.GOOS == "linux" {
		// Linux: read /proc/[pid]/stat for accurate CPU accounting
		type cpuTimes struct {
			utime uint64
			stime uint64
		}

		readProcTimes := func(pid int) (cpuTimes, bool) {
			data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
			if err != nil {
				return cpuTimes{}, false
			}
			fields := strings.Fields(string(data))
			if len(fields) < 15 {
				return cpuTimes{}, false
			}
			utime, _ := strconv.ParseUint(fields[13], 10, 64)
			stime, _ := strconv.ParseUint(fields[14], 10, 64)
			return cpuTimes{utime, stime}, true
		}

		readTotalCPU := func() uint64 {
			data, err := os.ReadFile("/proc/stat")
			if err != nil {
				return 0
			}
			lines := strings.Split(string(data), "\n")
			if len(lines) == 0 {
				return 0
			}
			fields := strings.Fields(lines[0])
			if len(fields) < 5 || fields[0] != "cpu" {
				return 0
			}
			var total uint64
			for _, f := range fields[1:] {
				v, _ := strconv.ParseUint(f, 10, 64)
				total += v
			}
			return total
		}

		// Snapshot 1
		prev := make(map[int]cpuTimes)
		for _, pid := range pids {
			if t, ok := readProcTimes(pid); ok {
				prev[pid] = t
			}
		}
		prevTotal := readTotalCPU()

		time.Sleep(cpuSampleMs * time.Millisecond)

		// Snapshot 2
		nextTotal := readTotalCPU()
		totalDelta := float64(nextTotal - prevTotal)
		if totalDelta <= 0 {
			totalDelta = 1
		}
		numCPU := float64(runtime.NumCPU())

		for _, pid := range pids {
			if t2, ok := readProcTimes(pid); ok {
				if t1, exists := prev[pid]; exists {
					procDelta := float64((t2.utime + t2.stime) - (t1.utime + t1.stime))
					cpuMap[pid] = (procDelta / totalDelta) * 100.0 * numCPU
				}
			}
		}
	}

	return cpuMap
}

// ===================== Sorting & Display =====================

// sortProcesses sorts the process slice by the given key (descending).
func sortProcesses(procs []ProcessInfo, key SortKey) {
	sort.Slice(procs, func(i, j int) bool {
		switch key {
		case SortByCPU:
			return procs[i].CPU > procs[j].CPU
		case SortByMem:
			return procs[i].MemPct > procs[j].MemPct
		case SortByRSS:
			return procs[i].MemRSS > procs[j].MemRSS
		}
		return false
	})
}

// clearScreen clears the terminal.
func clearScreen() {
	fmt.Print("\033[2J\033[H")
}

// printHeader prints the tool banner.
func printHeader(services []string) {
	fmt.Printf("%s%s╔══════════════════════════════════════════════════╗%s\n",
		colorBold, colorCyan, colorReset)
	fmt.Printf("%s%s║          svcwatch - Service Monitor              ║%s\n",
		colorBold, colorCyan, colorReset)
	fmt.Printf("%s%s╚══════════════════════════════════════════════════╝%s\n",
		colorBold, colorCyan, colorReset)
	fmt.Printf(" %sServices:%s %s\n", colorDim, colorReset, strings.Join(services, ", "))
	fmt.Printf(" %sInterval:%s %v  |  %sSort:%s CPU (desc)  |  %sCtrl+C%s to quit\n",
		colorDim, colorReset, pollInterval, colorDim, colorReset, colorDim, colorReset)
}

// printSeparator prints a table separator line.
func printSeparator() {
	fmt.Printf("%s%s%s\n", colorDim,
		"────────────────────────────────────────────────────────────────────────────",
		colorReset)
}

// printTable prints the process table.
func printTable(procs []ProcessInfo) {
	printSeparator()
	fmt.Printf(" %s%-8s %-20s %8s %8s %10s  %s%s\n",
		colorBold, "PID", "NAME", "CPU%", "MEM%", "RSS", "COMMAND", colorReset)
	printSeparator()

	if len(procs) == 0 {
		fmt.Printf(" %s(no matching processes found)%s\n", colorDim, colorReset)
	} else {
		for _, p := range procs {
			// Truncate display fields
			name := p.Name
			if len(name) > 20 {
				name = name[:17] + "..."
			}
			cmdDisplay := p.CmdLine
			if len(cmdDisplay) > 45 {
				cmdDisplay = cmdDisplay[:42] + "..."
			}

			fmt.Printf(" %-8d %-20s %s%7.1f%%%s %s%7.1f%%%s %10s  %s%s%s\n",
				p.PID,
				name,
				cpuColor(p.CPU), p.CPU, colorReset,
				memColor(p.MemPct), p.MemPct, colorReset,
				formatRSS(p.MemRSS),
				colorDim, cmdDisplay, colorReset,
			)
		}
	}
	printSeparator()
}

// ===================== Main =====================

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "%sUsage: svcwatch <service-name> [service-name2] ...%s\n\n", colorBold, colorReset)
		fmt.Fprintf(os.Stderr, "Monitor CPU and memory usage of system service processes.\n\n")
		fmt.Fprintf(os.Stderr, "%sExamples:%s\n", colorBold, colorReset)
		fmt.Fprintf(os.Stderr, "  svcwatch nginx\n")
		fmt.Fprintf(os.Stderr, "  svcwatch nginx mysql redis\n")
		fmt.Fprintf(os.Stderr, "  svcwatch python java\n\n")
		fmt.Fprintf(os.Stderr, "%sOptions:%s\n", colorBold, colorReset)
		fmt.Fprintf(os.Stderr, "  Polling interval: 5s (hardcoded)\n")
		fmt.Fprintf(os.Stderr, "  Sort:             CPU%% descending\n")
		os.Exit(1)
	}

	services := os.Args[1:]
	prevStats := make(map[int]*ProcessInfo)

	// Print initial banner (will be cleared on first refresh)
	printHeader(services)
	fmt.Printf("\n %sCollecting initial data...%s\n", colorDim, colorReset)

	for {
		// Step 1: Scan all processes via `ps`
		allStats, err := getProcessStats()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%sError: %v%s\n", colorRed, err, colorReset)
			time.Sleep(pollInterval)
			continue
		}

		// Step 2: Filter to matching services
		matched := filterByServices(allStats, services)

		// Step 3: Calculate accurate CPU usage
		if len(prevStats) > 0 && len(matched) > 0 {
			if runtime.GOOS == "linux" {
				// Use /proc-based measurement
				pids := make([]int, len(matched))
				for i, p := range matched {
					pids[i] = p.PID
				}
				cpuMap := measureCPU(pids)
				for i := range matched {
					if cpu, ok := cpuMap[matched[i].PID]; ok {
						matched[i].CPU = cpu
					}
				}
			} else {
				// macOS/other: compute CPU from RSS+pcpu deltas between snapshots
				for i := range matched {
					pid := matched[i].PID
					if prev, ok := prevStats[pid]; ok {
						// Use delta of pcpu as an approximation
						delta := matched[i].CPU - prev.CPU
						if delta < 0 {
							delta = 0
						}
						// Blend: favor current reading but smooth with delta
						matched[i].CPU = matched[i].CPU*0.7 + delta*0.3
					}
					// First time seeing this PID: use raw pcpu
				}
			}
		}

		// Step 4: Save current stats for next iteration
		prevStats = make(map[int]*ProcessInfo)
		for i := range matched {
			p := matched[i]
			prevStats[p.PID] = &p
		}

		// Step 5: Sort by CPU (descending)
		sortProcesses(matched, SortByCPU)

		// Step 6: Display
		clearScreen()
		printHeader(services)
		fmt.Printf(" %sTime:%s %s  |  %sMatched:%s %d processes\n",
			colorDim, colorReset,
			time.Now().Format("2006-01-02 15:04:05"),
			colorDim, colorReset, len(matched))
		printTable(matched)

		// Step 7: Sleep
		time.Sleep(pollInterval)
	}
}
