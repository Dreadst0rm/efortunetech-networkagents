package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"networksentinel/processinfo"
	"networksentinel/scanner"
	"networksentinel/version"
)

// Data is an alias for ReportData, kept for backward compatibility.
type Data = ReportData

// WhitelistedIP represents a whitelisted IP with its comment.
type WhitelistedIP struct {
	IP      string
	Comment string
}

// Findings summarizes the risk analysis.
type Findings struct {
	TotalOutbound       int
	ExternalEndpoints   int
	SuspiciousPorts     int
	SuspiciousProcs     int
	HighestRisk         scanner.RiskLevel
	CriticalCount       int
	HighCount           int
	MediumCount         int
	LowCount            int
	PrivEscalationCount int
	WhitelistedCount    int
}

// GenerateMarkdown writes a Markdown report to disk.
func GenerateMarkdown(data Data, filename string) error {
	var sb strings.Builder

	writeHeader(&sb, data)
	writeSystemSection(&sb, data.System)
	writeConnectionsSummary(&sb, data.Connections)
	writeExternalEndpoints(&sb, data.Connections)
	writeDNSQueries(&sb, data.DNSQueries)
	writeSuspiciousConnections(&sb, data.Connections)
	writeRiskAnalysis(&sb, data.Risks)
	writeWhitelistedConnections(&sb, data.Risks, data.Whitelist)
	writeTopProcesses(&sb, data.Connections, data.Processes)
	writePrivilegeEscalation(&sb, data.Security)
	writeBaselineComparison(&sb, data.Baseline)
	writeKeyFindings(&sb, data.Connections, data.Risks, data.Security)

	return os.WriteFile(filename, []byte(sb.String()), 0644)
}

// writeHeader writes the report title and version header.
func writeHeader(sb *strings.Builder, data ReportData) {
	sb.WriteString("# Process Network Analysis Report\n\n")
	sb.WriteString(fmt.Sprintf("**Version:** %s | **Scan time:** %s\n\n", version.Version, time.Now().Format(time.RFC1123)))
}

// writeSystemSection writes the System Information section.
func writeSystemSection(sb *strings.Builder, sys SystemInfo) {
	sb.WriteString("## System Information\n\n")
	if sys.Hostname != "" {
		sb.WriteString("| Field | Value |\n")
		sb.WriteString("|-------|-----|\n")
		sb.WriteString(fmt.Sprintf("| Hostname | `%s` |\n", sys.Hostname))
		sb.WriteString(fmt.Sprintf("| OS | `%s` |\n", sys.OSPlatform))
		if len(sys.LocalIPs) > 0 {
			sb.WriteString(fmt.Sprintf("| Local IPs | `%s` |\n", strings.Join(sys.LocalIPs, ", ")))
		}
	}
	sb.WriteString("\n")
}

// writeConnectionsSummary writes the Network Connections Summary section.
func writeConnectionsSummary(sb *strings.Builder, conns []ConnectionReport) {
	sb.WriteString("## Network Connections Summary\n\n")
	if len(conns) == 0 {
		sb.WriteString("No network connections found.\n\n")
		return
	}
	outbound := 0
	inbound := 0
	stateCounts := make(map[string]int)
	for _, c := range conns {
		stateCounts[c.State]++
		if c.Direction == "outbound" {
			outbound++
		} else {
			inbound++
		}
	}
	sb.WriteString("| Metric | Count |\n")
	sb.WriteString("|--------|-------|\n")
	sb.WriteString(fmt.Sprintf("| Total connections | %d |\n", len(conns)))
	sb.WriteString(fmt.Sprintf("| Outbound | %d |\n", outbound))
	sb.WriteString(fmt.Sprintf("| Inbound | %d |\n", inbound))
	var states []string
	for s, n := range stateCounts {
		states = append(states, fmt.Sprintf("%s=%d", s, n))
	}
	sort.Strings(states)
	sb.WriteString(fmt.Sprintf("| Connection states | %s |\n", strings.Join(states, "; ")))
	sb.WriteString("\n")
}

// writeExternalEndpoints writes the External Endpoints section.
func writeExternalEndpoints(sb *strings.Builder, conns []ConnectionReport) {
	sb.WriteString("\n## External Endpoints\n\n")
	extMap := make(map[string][]int)
	extDNS := make(map[string]string)
	for _, c := range conns {
		if IsExternal(c) && c.Direction == "outbound" {
			if _, ok := extMap[c.RemoteAddr]; !ok {
				extMap[c.RemoteAddr] = []int{}
			}
			exists := false
			for _, p := range extMap[c.RemoteAddr] {
				if p == c.RemotePort {
					exists = true
					break
				}
			}
			if !exists {
				extMap[c.RemoteAddr] = append(extMap[c.RemoteAddr], c.RemotePort)
			}
			if c.DNSName != "" && extDNS[c.RemoteAddr] == "" {
				extDNS[c.RemoteAddr] = c.DNSName
			}
		}
	}
	if len(extMap) == 0 {
		sb.WriteString("No external outbound connections found.\n\n")
	} else {
		var addrs []string
		for addr := range extMap {
			addrs = append(addrs, addr)
		}
		sort.Strings(addrs)
		sb.WriteString("| Remote Address | DNS Name | Ports |\n")
		sb.WriteString("|------|----------|----|\n")
		for _, addr := range addrs {
			var ports []string
			for _, p := range extMap[addr] {
				ports = append(ports, strconv.Itoa(p))
			}
			sort.Strings(ports)
			dnsName := extDNS[addr]
			sb.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` |\n", addr, dnsName, strings.Join(ports, ", ")))
		}
		sb.WriteString("\n")
	}
}

// writeDNSQueries writes the DNS Queries section.
func writeDNSQueries(sb *strings.Builder, dnsQueries *DNSCaptureReport) {
	sb.WriteString("\n## DNS Queries\n\n")
	if dnsQueries != nil && len(dnsQueries.Queries) > 0 {
		sb.WriteString("| Process | PID | Query Name |\n")
		sb.WriteString("|---------|---|----------|\n")
		for _, q := range dnsQueries.Queries {
			process := q.Process
			if process == "" {
				process = fmt.Sprintf("PID:%d", q.PID)
			}
			sb.WriteString(fmt.Sprintf("| `%s` | %d | `%s` |\n", process, q.PID, q.QueryName))
		}
		sb.WriteString("\n")
	} else {
		sb.WriteString("No DNS queries captured.\n\n")
	}
}

// writeSuspiciousConnections writes the Suspicious Connections section.
func writeSuspiciousConnections(sb *strings.Builder, conns []ConnectionReport) {
	sb.WriteString("\n## Suspicious Connections\n\n")
	var suspiciousConns []ConnectionReport
	for _, c := range conns {
		if IsSuspicious(c) {
			suspiciousConns = append(suspiciousConns, c)
		}
	}
	if len(suspiciousConns) == 0 {
		sb.WriteString("No suspicious connections found.\n\n")
	} else {
		sb.WriteString("| Process | PID | DNS Name | Remote Address | Port | State |\n")
		sb.WriteString("|---------|---|----------|------|-----|-------|\n")
		for _, c := range suspiciousConns {
			sb.WriteString(fmt.Sprintf("| `%s` | %d | `%s` | `%s` | %d | `%s` |\n", c.Process, c.ProcessID, c.DNSName, c.RemoteAddr, c.RemotePort, c.State))
		}
		sb.WriteString("\n")
	}
}

// writeRiskAnalysis writes the Risk Analysis Summary section.
func writeRiskAnalysis(sb *strings.Builder, risks []RiskReport) {
	sb.WriteString("\n## Risk Analysis Summary\n\n")
	if len(risks) == 0 {
		sb.WriteString("No suspicious outbound connections detected.\n\n")
		return
	}
	critical, high, medium, low := 0, 0, 0, 0
	for _, r := range risks {
		switch r.RiskLevel {
		case scanner.RiskCritical:
			critical++
		case scanner.RiskHigh:
			high++
		case scanner.RiskMedium:
			medium++
		case scanner.RiskLow:
			low++
		}
	}
	sb.WriteString("| Risk Level | Count |\n")
	sb.WriteString("|-----------|------|\n")
	sb.WriteString(fmt.Sprintf("| **CRITICAL** | %d |\n", critical))
	sb.WriteString(fmt.Sprintf("| **HIGH** | %d |\n", high))
	sb.WriteString(fmt.Sprintf("| **MEDIUM** | %d |\n", medium))
	sb.WriteString(fmt.Sprintf("| **LOW** | %d |\n", low))
	sb.WriteString(fmt.Sprintf("| **TOTAL** | %d |\n", len(risks)))
	sb.WriteString("\n")
}

// writeWhitelistedConnections writes the Whitelisted Connections section.
func writeWhitelistedConnections(sb *strings.Builder, risks []RiskReport, whitelist []WhitelistedIP) {
	sb.WriteString("\n## Whitelisted Connections\n\n")
	if len(risks) > 0 {
		var whitelisted []RiskReport
		for _, r := range risks {
			if r.IsWhitelisted {
				whitelisted = append(whitelisted, r)
			}
		}
		if len(whitelisted) == 0 {
			sb.WriteString("No whitelisted connections detected.\n\n")
		} else {
			sb.WriteString("| Process | PID | Remote Address | Port | DNS Name | Comment |\n")
			sb.WriteString("|---------|---|------|-----|----------|---------|\n")
			for _, r := range whitelisted {
				comment := ""
				for _, w := range whitelist {
					if strings.EqualFold(w.IP, r.RemoteAddr) {
						comment = sanitizeMarkdown(w.Comment)
						break
					}
				}
				sb.WriteString(fmt.Sprintf("| `%s` | %d | `%s` | %d | `%s` | `%s` |\n",
					r.Process, r.ProcessID, r.RemoteAddr, r.RemotePort, r.DNSName, comment))
			}
			sb.WriteString("\n")
		}
	} else {
		sb.WriteString("No whitelisted connections detected.\n\n")
	}
}

// writeTopProcesses writes the Top Processes by Network Activity section.
func writeTopProcesses(sb *strings.Builder, conns []ConnectionReport, procs []ProcessReport) {
	sb.WriteString("\n## Top Processes by Network Activity\n\n")
	procCount := make(map[string]int)
	procPID := make(map[string]int)
	for _, c := range conns {
		if c.Process != "" {
			procCount[c.Process]++
			procPID[c.Process] = c.ProcessID
		}
	}
	var procNames []string
	for p := range procCount {
		procNames = append(procNames, p)
	}
	sort.Slice(procNames, func(i, j int) bool {
		return procCount[procNames[i]] > procCount[procNames[j]]
	})
	if len(procNames) == 0 {
		sb.WriteString("No process data available.\n\n")
	} else {
		sb.WriteString("| Process | PID | Connections |\n")
		sb.WriteString("|---------|---|-----------|\n")
		for _, p := range procNames[:min(20, len(procNames))] {
			sb.WriteString(fmt.Sprintf("| `%s` | %d | %d |\n", p, procPID[p], procCount[p]))
		}
		sb.WriteString("\n")
	}
}

// writePrivilegeEscalation writes the Privilege Escalation Analysis section.
func writePrivilegeEscalation(sb *strings.Builder, security []SecurityReport) {
	sb.WriteString("\n## Privilege Escalation Analysis\n\n")
	escalationCount := 0
	if len(security) > 0 {
		sb.WriteString("| PID | Process | Privilege | Signed | Exe Path |\n")
		sb.WriteString("|---|---------|-----------|--------|----------|\n")
		var pids []int
		for _, s := range security {
			pids = append(pids, s.PID)
		}
		sort.Ints(pids)
		for _, pid := range pids {
			var info SecurityReport
			for _, s := range security {
				if s.PID == pid {
					info = s
					break
				}
			}
			isElevated := info.PrivLevel == "elevated" || info.PrivLevel == "system"
			if isElevated && !info.IsSigned {
				sb.WriteString(fmt.Sprintf("| %d | `%s` | `%s` | %v | `%s` |\n",
					info.PID, info.Name, info.PrivLevel, info.IsSigned, info.ExePath))
				if isPrivEscalation(info) {
					escalationCount++
				}
			}
		}
	}
	if escalationCount == 0 {
		sb.WriteString("No privilege escalation risks detected.\n\n")
	} else {
		sb.WriteString(fmt.Sprintf("\n**%d process(es) with privilege escalation risk (elevated + unsigned + temp path)**\n\n", escalationCount))
	}
}

// isPrivEscalation checks if a SecurityReport indicates privilege escalation risk.
func isPrivEscalation(s SecurityReport) bool {
	isElevated := s.PrivLevel == "elevated" || s.PrivLevel == "system"
	return isElevated && !s.IsSigned && processinfo.IsSuspiciousPath(s.ExePath)
}

// writeBaselineComparison writes the Baseline Comparison section.
func writeBaselineComparison(sb *strings.Builder, bl BaselineReport) {
	sb.WriteString("\n## Baseline Comparison\n\n")
	if bl.BaselineAge > 0 || len(bl.New) > 0 || len(bl.Gone) > 0 {
		sb.WriteString(fmt.Sprintf("**Previous baseline age:** %s\n\n", bl.BaselineAge.Round(time.Second)))
		sb.WriteString(fmt.Sprintf("| Category | Count |\n"))
		sb.WriteString("|----------|-------|\n")
		sb.WriteString(fmt.Sprintf("| **New connections** | %d |\n", len(bl.New)))
		sb.WriteString(fmt.Sprintf("| **Disappeared** | %d |\n", len(bl.Gone)))
		sb.WriteString(fmt.Sprintf("| **Unchanged** | %d |\n", len(bl.Unchanged)))
		sb.WriteString("\n")

		if len(bl.New) > 0 {
			sb.WriteString("### New Connections\n\n")
			sb.WriteString("| Process | PID | DNS Name | Remote Address | Port | State |\n")
			sb.WriteString("|---------|---|----------|------|-----|-------|\n")
			for _, e := range bl.New {
				sb.WriteString(fmt.Sprintf("| `%s` | %d | `%s` | `%s` | %d | `%s` |\n",
					e.Process, e.ProcessID, "", e.RemoteAddr, e.RemotePort, e.State))
			}
			sb.WriteString("\n")
		}

		if len(bl.Gone) > 0 {
			sb.WriteString("### Disappeared Connections\n\n")
			sb.WriteString("| Process | PID | DNS Name | Remote Address | Port | State |\n")
			sb.WriteString("|---------|---|----------|------|-----|-------|\n")
			for _, e := range bl.Gone {
				sb.WriteString(fmt.Sprintf("| `%s` | %d | `%s` | `%s` | %d | `%s` |\n",
					e.Process, e.ProcessID, "", e.RemoteAddr, e.RemotePort, e.State))
			}
			sb.WriteString("\n")
		}
	} else {
		sb.WriteString("No previous baseline found. Run the scanner again to establish a comparison.\n\n")
	}
}

// writeKeyFindings writes the Key Findings section.
func writeKeyFindings(sb *strings.Builder, conns []ConnectionReport, risks []RiskReport, security []SecurityReport) {
	findings := countFindings(conns, risks, security)
	sb.WriteString("\n## Key Findings\n\n")
	sb.WriteString("| Finding | Count |\n")
	sb.WriteString("|---------|------|\n")
	sb.WriteString(fmt.Sprintf("| Outbound connections | %d |\n", findings.TotalOutbound))
	sb.WriteString(fmt.Sprintf("| External endpoints | %d |\n", findings.ExternalEndpoints))
	sb.WriteString(fmt.Sprintf("| Suspicious ports | %d |\n", findings.SuspiciousPorts))
	sb.WriteString(fmt.Sprintf("| Suspicious processes | %d |\n", findings.SuspiciousProcs))
	sb.WriteString(fmt.Sprintf("| Critical risk connections | %d |\n", findings.CriticalCount))
	sb.WriteString(fmt.Sprintf("| High risk connections | %d |\n", findings.HighCount))
	sb.WriteString(fmt.Sprintf("| Medium risk connections | %d |\n", findings.MediumCount))
	sb.WriteString(fmt.Sprintf("| Low risk connections | %d |\n", findings.LowCount))
	sb.WriteString(fmt.Sprintf("| Privilege escalation risks | %d |\n", findings.PrivEscalationCount))
	sb.WriteString(fmt.Sprintf("| Whitelisted connections | %d |\n", findings.WhitelistedCount))
}

// IsExternal returns true if the connection goes to an external (non-private) IP.
func IsExternal(c ConnectionReport) bool {
	return scanner.IsExternalIP(c.RemoteAddr)
}

// IsSuspicious returns true if the connection target is outside the local machine.
func IsSuspicious(c ConnectionReport) bool {
	return !IsLocal(c.RemoteAddr)
}

// IsLocal returns true for loopback or private IP ranges (including IPv6).
func IsLocal(addr string) bool {
	return scanner.IsPrivateIP(addr)
}

// IsSuspiciousProcess checks whether the process name is one that warrants scrutiny.
func IsSuspiciousProcess(name string) bool {
	for n := range scanner.SuspiciousProcessNamesList() {
		if strings.ToLower(n) == strings.ToLower(name) {
			return true
		}
	}
	return false
}

// Summarize returns a Findings summary from ReportData.
func Summarize(data ReportData) Findings {
	privEscCount := 0
	for _, sec := range data.Security {
		isElevated := sec.PrivLevel == "elevated" || sec.PrivLevel == "system"
		if isElevated && !sec.IsSigned {
			privEscCount++
		}
	}
	return countFindings(data.Connections, data.Risks, data.Security)
}

func countFindings(conns []ConnectionReport, risks []RiskReport, security []SecurityReport) Findings {
	f := Findings{}
	seenEndpoints := make(map[string]bool)
	seenSuspicious := make(map[int]bool)
	for _, c := range conns {
		if c.Direction == "outbound" && c.RemoteAddr != "" {
			f.TotalOutbound++
		}
		if IsExternal(c) && c.Direction == "outbound" {
			key := fmt.Sprintf("%s:%d", c.RemoteAddr, c.RemotePort)
			if !seenEndpoints[key] {
				f.ExternalEndpoints++
				seenEndpoints[key] = true
			}
		}
		if scanner.IsSuspiciousPort(c.RemotePort) {
			f.SuspiciousPorts++
		}
		if IsSuspiciousProcess(c.Process) {
			seenSuspicious[c.ProcessID] = true
		}
	}
	f.SuspiciousProcs = len(seenSuspicious)
	f.PrivEscalationCount = len(security)

	for _, r := range risks {
		switch r.RiskLevel {
		case scanner.RiskCritical:
			f.CriticalCount++
		case scanner.RiskHigh:
			f.HighCount++
		case scanner.RiskMedium:
			f.MediumCount++
		case scanner.RiskLow:
			f.LowCount++
		}
		if f.HighestRisk == "" || r.RiskLevel > f.HighestRisk {
			f.HighestRisk = r.RiskLevel
		}
		if r.IsWhitelisted {
			f.WhitelistedCount++
		}
	}
	return f
}

func sanitizeMarkdown(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "`", "\\`")
}

// GenerateJSON writes the full scan data as a JSON file.
func GenerateJSON(data ReportData, filename string) error {
	type jsonReport struct {
		Version     string                    `json:"version"`
		ScanTime    string                    `json:"scan_time"`
		System      SystemInfo                `json:"system"`
		Connections []ConnectionReport        `json:"connections"`
		Processes   []ProcessReport           `json:"processes"`
		Risks       []RiskReport              `json:"risks"`
		Security    []SecurityReport          `json:"security"`
		Baseline    BaselineReport            `json:"baseline"`
		Findings    Findings                  `json:"findings"`
		DNSLookups  int                       `json:"dns_lookups"`
	}

	dnsCount := 0
	for _, c := range data.Connections {
		if c.DNSName != "" {
			dnsCount++
		}
	}
	out := jsonReport{
		Version:     version.Version,
		ScanTime:    time.Now().Format(time.RFC3339),
		System:      data.System,
		Connections: data.Connections,
		Processes:   data.Processes,
		Risks:       data.Risks,
		Security:    data.Security,
		Baseline:    data.Baseline,
		Findings:    Summarize(data),
		DNSLookups:  dnsCount,
	}

	f, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create JSON file: %w", err)
	}
	defer f.Close()

	enc2 := json.NewEncoder(f)
	enc2.SetIndent("", "  ")
	if err := enc2.Encode(out); err != nil {
		return fmt.Errorf("failed to encode JSON: %w", err)
	}

	return nil
}

// GenerateCSV writes connections and risks as CSV files.
func GenerateCSV(data ReportData, connectionsFile string, risksFile string) error {
	if err := writeConnectionsCSV(data.Connections, connectionsFile); err != nil {
		return err
	}
	if err := writeRisksCSV(data.Risks, risksFile); err != nil {
		return err
	}
	return nil
}

func writeConnectionsCSV(conns []ConnectionReport, filename string) error {
	f, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create CSV file: %w", err)
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	header := []string{"ProcessID", "Process", "Executable", "LocalAddr", "LocalPort", "DNSName", "RemoteAddr", "RemotePort", "Protocol", "State", "Direction"}
	if err := w.Write(header); err != nil {
		return fmt.Errorf("failed to write CSV header: %w", err)
	}

	for _, c := range conns {
		record := []string{
			fmt.Sprintf("%d", c.ProcessID),
			c.Process,
			c.Executable,
			c.LocalAddr,
			fmt.Sprintf("%d", c.LocalPort),
			c.DNSName,
			c.RemoteAddr,
			fmt.Sprintf("%d", c.RemotePort),
			c.Protocol,
			c.State,
			c.Direction,
		}
		if err := w.Write(record); err != nil {
			return fmt.Errorf("failed to write CSV record: %w", err)
		}
	}

	return nil
}

func writeRisksCSV(risks []RiskReport, filename string) error {
	f, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create CSV file: %w", err)
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	header := []string{"RiskLevel", "ProcessID", "Process", "LocalAddr", "LocalPort", "RemoteAddr", "RemotePort", "State", "Direction", "Reasons"}
	if err := w.Write(header); err != nil {
		return fmt.Errorf("failed to write CSV header: %w", err)
	}

	for _, r := range risks {
		record := []string{
			string(r.RiskLevel),
			fmt.Sprintf("%d", r.ProcessID),
			r.Process,
			r.LocalAddr,
			fmt.Sprintf("%d", r.LocalPort),
			r.RemoteAddr,
			fmt.Sprintf("%d", r.RemotePort),
			r.State,
			r.Direction,
			strings.Join(r.RiskReasons, "; "),
		}
		if err := w.Write(record); err != nil {
			return fmt.Errorf("failed to write CSV record: %w", err)
		}
	}

	return nil
}
