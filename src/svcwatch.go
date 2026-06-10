package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const pollInterval = 5 * time.Second

type ProcessInfo struct {
	PID     int
	User    string
	CPU     float64
	MEM     float64
	VSZ     int64
	RSS     int64
	Command string
}

func main() {
	sortBy := flag.String("sort", "cpu", "Sort by: cpu, mem")
	services := flag.String("services", "", "Comma-separated list of service/process names to monitor (e.g. nginx,sshd,docker)")
	flag.Parse()

	if *services == "" {
		fmt.Fprintln(os.Stderr, "Usage: svcwatch -services=nginx,sshd,docker [-sort=cpu|mem]")
		fmt.Fprintln(os.Stderr, "  -services  Comma-separated process names to monitor (required)")
		fmt.Fprintln(os.Stderr, "  -sort      Sort by 'cpu' or 'mem' (default: cpu)")
		os.Exit(1)
	}

	sortField := strings.ToLower(*sortBy)
	if sortField != "cpu" && sortField != "mem" {
		fmt.Fprintf(os.Stderr, "Invalid sort field: %s (use 'cpu' or 'mem')\n", sortField)
		os.Exit(1)
	}

	svcList := strings.Split(*services, ",")
	for i := range svcList {
		svcList[i] = strings.TrimSpace(svcList[i])
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	fmt.Printf("Monitoring services: %s | Sort by: %s | Interval: %v\n", strings.Join(svcList, ", "), sortField, pollInterval)
	fmt.Println(strings.Repeat("-", 80))

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	// Run immediately on start, then every pollInterval
	printProcesses(svcList, sortField)

	for {
		select {
		case <-ticker.C:
			printProcesses(svcList, sortField)
		case sig := <-sigCh:
			fmt.Printf("\nReceived %v, exiting.\n", sig)
			os.Exit(0)
		}
	}
}

func printProcesses(svcList []string, sortField string) {
	procs := getProcesses(svcList)
	if len(procs) == 0 {
		fmt.Printf("[%s] No matching processes found.\n\n", time.Now().Format("15:04:05"))
		return
	}

	sort.Slice(procs, func(i, j int) bool {
		if sortField == "mem" {
			return procs[i].MEM > procs[j].MEM
		}
		return procs[i].CPU > procs[j].CPU
	})

	fmt.Printf("[%s] Found %d process(es):\n", time.Now().Format("15:04:05"), len(procs))
	fmt.Printf("%-8s %-12s %8s %8s %12s %12s  %s\n", "PID", "USER", "CPU%", "MEM%", "VSZ(KB)", "RSS(KB)", "COMMAND")
	fmt.Println(strings.Repeat("-", 80))

	var totalCPU, totalMEM float64
	for _, p := range procs {
		fmt.Printf("%-8d %-12s %8.1f %8.1f %12d %12d  %s\n",
			p.PID, p.User, p.CPU, p.MEM, p.VSZ, p.RSS, p.Command)
		totalCPU += p.CPU
		totalMEM += p.MEM
	}
	fmt.Println(strings.Repeat("-", 80))
	fmt.Printf("%-21s %8.1f %8.1f\n", "TOTAL", totalCPU, totalMEM)
	fmt.Println()
}

func getProcesses(svcList []string) []ProcessInfo {
	// Use ps to get process info; works on macOS and Linux
	out, err := exec.Command("ps", "aux").Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error running ps: %v\n", err)
		return nil
	}

	lines := strings.Split(string(out), "\n")
	if len(lines) < 2 {
		return nil
	}

	// Build regex patterns for matching service names
	patterns := make([]*regexp.Regexp, len(svcList))
	for i, svc := range svcList {
		patterns[i] = regexp.MustCompile(`(?i)(^|/)` + regexp.QuoteMeta(svc) + `(\s|$|:)`)
	}

	var results []ProcessInfo

	// Skip header line (first line)
	spaceRe := regexp.MustCompile(`\s+`)
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		fields := spaceRe.Split(line, 11)
		if len(fields) < 11 {
			continue
		}

		command := fields[10]

		matched := false
		for _, pattern := range patterns {
			if pattern.MatchString(command) {
				matched = true
				break
			}
		}
		// Also do simple substring match on the command
		if !matched {
			cmdLower := strings.ToLower(command)
			for _, svc := range svcList {
				if strings.Contains(cmdLower, strings.ToLower(svc)) {
					matched = true
					break
				}
			}
		}

		if !matched {
			continue
		}

		// Skip our own process
		pid, _ := strconv.Atoi(fields[1])
		if pid == os.Getpid() {
			continue
		}

		cpu, _ := strconv.ParseFloat(fields[2], 64)
		mem, _ := strconv.ParseFloat(fields[3], 64)
		vsz, _ := strconv.ParseInt(fields[4], 10, 64)
		rss, _ := strconv.ParseInt(fields[5], 10, 64)

		results = append(results, ProcessInfo{
			PID:     pid,
			User:    fields[0],
			CPU:     cpu,
			MEM:     mem,
			VSZ:     vsz,
			RSS:     rss,
			Command: command,
		})
	}

	return results
}
