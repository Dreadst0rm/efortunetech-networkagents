package report

import (
	"time"

	"networksentinel/baseline"
	"networksentinel/dns"
	"networksentinel/processinfo"
	"networksentinel/scanner"
	"networksentinel/systeminfo"
)

// ReportData is the presentation-layer data shape for all report generators.
// It decouples the report package from scanner, processinfo, dns, baseline,
// and systeminfo by using report-native types instead of raw domain types.
type ReportData struct {
	System      SystemInfo
	Connections []ConnectionReport
	Processes   []ProcessReport
	Risks       []RiskReport
	Security    []SecurityReport
	Baseline    BaselineReport
	Whitelist   []WhitelistedIP
	DNSQueries  *DNSCaptureReport
}

// SystemInfo holds system details for report display.
type SystemInfo struct {
	Hostname   string
	OSPlatform string
	LocalIPs   []string
	MACAddrs   []string
}

// ConnectionReport is a presentation-layer representation of a network connection.
type ConnectionReport struct {
	ProcessID  int
	Process    string
	Executable string
	LocalAddr  string
	LocalPort  int
	RemoteAddr string
	RemotePort int
	Protocol   string
	State      string
	Direction  string
	DNSName    string
}

// ProcessReport is a presentation-layer representation of a process entry.
type ProcessReport struct {
	PID  int
	Name string
}

// RiskReport is a presentation-layer representation of a connection risk.
type RiskReport struct {
	ConnectionReport
	RiskLevel     scanner.RiskLevel
	RiskReasons   []string
	IsSuspicious  bool
	IsWhitelisted bool
}

// SecurityReport carries per-PID security context for privilege escalation display.
type SecurityReport struct {
	PID       int
	Name      string
	Username  string
	ExePath   string
	PrivLevel string
	IsSystem  bool
	Integrity string
	Signer    string
	IsSigned  bool
}

// BaselineReport holds the presentation-layer baseline diff.
type BaselineReport struct {
	New         []baseline.Entry
	Gone        []baseline.Entry
	Unchanged   []baseline.Entry
	BaselineAge time.Duration
}

// DNSCaptureReport holds captured DNS queries for report display.
type DNSCaptureReport struct {
	Timestamp     time.Time
	Hostname      string
	Queries       []dns.Query
	Suspicious    []dns.SuspiciousDomainResult
	CaptureMethod string
}

// ToReportData converts raw scan data into the presentation-layer ReportData.
// This is the single mapping point between domain types and report types.
func ToReportData(
	sys *systeminfo.SystemDetails,
	conns []scanner.Connection,
	procs []scanner.ProcessEntry,
	risks []scanner.ConnectionRisk,
	secInfo map[int]processinfo.Info,
	diff baseline.DiffResult,
	whitelist []WhitelistedIP,
	dnsResult *dns.CaptureResult,
) ReportData {
	rd := ReportData{
		Processes: make([]ProcessReport, len(procs)),
		Risks:     make([]RiskReport, len(risks)),
	}

	if sys != nil {
		rd.System = SystemInfo{
			Hostname:   sys.Hostname,
			OSPlatform: sys.OSPlatform,
			LocalIPs:   sys.LocalIPs,
			MACAddrs:   sys.MACAddresses,
		}
	}

	rd.Connections = make([]ConnectionReport, len(conns))
	for i, c := range conns {
		rd.Connections[i] = ConnectionReport{
			ProcessID:  c.ProcessID,
			Process:    c.Process,
			Executable: c.Executable,
			LocalAddr:  c.LocalAddr,
			LocalPort:  c.LocalPort,
			RemoteAddr: c.RemoteAddr,
			RemotePort: c.RemotePort,
			Protocol:   c.Protocol,
			State:      c.State,
			Direction:  c.Direction,
			DNSName:    c.DNSName,
		}
	}

	for i, p := range procs {
		rd.Processes[i] = ProcessReport{PID: p.PID, Name: p.Name}
	}

	for i, r := range risks {
		rd.Risks[i] = RiskReport{
			ConnectionReport: ConnectionReport{
				ProcessID:  r.ProcessID,
				Process:    r.Process,
				Executable: r.Executable,
				LocalAddr:  r.LocalAddr,
				LocalPort:  r.LocalPort,
				RemoteAddr: r.RemoteAddr,
				RemotePort: r.RemotePort,
				Protocol:   r.Protocol,
				State:      r.State,
				Direction:  r.Direction,
				DNSName:    r.DNSName,
			},
			RiskLevel:     r.RiskLevel,
			RiskReasons:   r.RiskReasons,
			IsSuspicious:  r.IsSuspicious,
			IsWhitelisted: r.IsWhitelisted,
		}
	}

	if secInfo != nil {
		rd.Security = make([]SecurityReport, 0, len(secInfo))
		for _, info := range secInfo {
			rd.Security = append(rd.Security, SecurityReport{
				PID:       info.PID,
				Name:      info.Name,
				Username:  info.Username,
				ExePath:   info.ExePath,
				PrivLevel: string(info.PrivLevel),
				IsSystem:  info.IsSystem,
				Integrity: info.Integrity.String(),
				Signer:    info.Signer,
				IsSigned:  info.IsSigned,
			})
		}
	}

	rd.Baseline = BaselineReport{
		New:         diff.New,
		Gone:        diff.Gone,
		Unchanged:   diff.Unchanged,
		BaselineAge: diff.BaselineAge,
	}

	if dnsResult != nil {
		rd.DNSQueries = &DNSCaptureReport{
			Timestamp:     dnsResult.Timestamp,
			Hostname:      dnsResult.Hostname,
			Queries:       dnsResult.Queries,
			Suspicious:    dnsResult.Suspicious,
			CaptureMethod: dnsResult.CaptureMethod,
		}
	}

	return rd
}
