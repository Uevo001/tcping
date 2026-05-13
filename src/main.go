package main

import (
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	version     = "v1.9.7"
	copyright   = "Copyright (c) 2026. All rights reserved."
	programName = "TCPing"

	defaultCSVFlushEvery = 50
	defaultCSVFlushTick  = 1 * time.Second

	defaultPort = 80
)

// =====================
// Options
// =====================

type Options struct {
	UseIPv4       bool
	UseIPv6       bool
	Count         int           // 0 = infinite
	Interval      time.Duration // ping interval
	Timeout       time.Duration // dial timeout
	DNSTimeout    time.Duration // dns lookup timeout
	DNSServer     string        // optional DNS server, supports ip or ip:port
	ColorOutput   bool
	VerboseMode   bool
	ShowTimestamp bool
	ShowVersion   bool
	ShowHelp      bool
	Language      string
	Port          int // default is set by flags (80). Must be 1..65535.

	CSVAuto       bool
	CSVPath       string
	CSVFlushEvery int           // flush every N rows
	CSVFlushTick  time.Duration // also flush on tick
}

// =====================
// Statistics (Duration-based)
// =====================

type Statistics struct {
	mu sync.Mutex

	sentCount      int64
	respondedCount int64

	minRTT time.Duration
	maxRTT time.Duration
	sumRTT time.Duration

	lastRTT     time.Duration
	sumJitter   time.Duration
	jitterCount int64

	initialized bool
}

func (s *Statistics) Update(rtt time.Duration, success bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sentCount++
	if !success {
		return
	}
	s.respondedCount++
	s.sumRTT += rtt

	if !s.initialized {
		s.minRTT = rtt
		s.maxRTT = rtt
		s.lastRTT = rtt
		s.initialized = true
		return
	}

	j := rtt - s.lastRTT
	if j < 0 {
		j = -j
	}
	s.sumJitter += j
	s.jitterCount++
	s.lastRTT = rtt

	if rtt < s.minRTT {
		s.minRTT = rtt
	}
	if rtt > s.maxRTT {
		s.maxRTT = rtt
	}
}

func (s *Statistics) SentCount() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sentCount
}

type StatsSnapshot struct {
	Sent      int64
	Received  int64
	Min       time.Duration
	Max       time.Duration
	Avg       time.Duration
	JitterAvg time.Duration
}

func (s *Statistics) Snapshot() StatsSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	var avg time.Duration
	if s.respondedCount > 0 {
		avg = time.Duration(s.sumRTT.Nanoseconds() / s.respondedCount)
	}

	var jitterAvg time.Duration
	if s.jitterCount > 0 {
		jitterAvg = time.Duration(s.sumJitter.Nanoseconds() / s.jitterCount)
	}

	return StatsSnapshot{
		Sent:      s.sentCount,
		Received:  s.respondedCount,
		Min:       s.minRTT,
		Max:       s.maxRTT,
		Avg:       avg,
		JitterAvg: jitterAvg,
	}
}

// =====================
// Runner
// =====================

type Runner struct {
	opts *Options

	host string
	port string

	chosenIP string // display + dial (JoinHostPort will bracket IPv6)
	ipType   string
	allIPs   []net.IP

	stats *Statistics

	csv   chan []string
	csvWG sync.WaitGroup
}

func NewRunner(opts *Options, host, port string) *Runner {
	return &Runner{
		opts:  opts,
		host:  host,
		port:  port,
		stats: &Statistics{},
	}
}

func (r *Runner) DisplayHost() string {
	if net.ParseIP(r.host) == nil && r.chosenIP != "" {
		return fmt.Sprintf("%s [%s]", r.host, r.chosenIP)
	}
	if r.chosenIP != "" {
		return r.chosenIP
	}
	return r.host
}

func (r *Runner) PrintSummary() {
	printSummary(r.stats, r.opts.VerboseMode, r.DisplayHost(), r.port, r.opts.Language)
}

func (r *Runner) SentCount() int64 {
	return r.stats.SentCount()
}

func (r *Runner) Run(ctx context.Context) error {
	if err := r.resolve(ctx); err != nil {
		return err
	}

	r.printIntro()

	if r.opts.CSVAuto {
		if r.opts.CSVPath == "" {
			r.opts.CSVPath = fmt.Sprintf("tcping_results_%s_%s.csv",
				sanitizeFilename(r.host),
				time.Now().Format("20060102-150405"))
		}
		r.csv = startCSVWriter(r.opts.CSVPath, &r.csvWG, r.opts.CSVFlushEvery, r.opts.CSVFlushTick, r.opts.Language)
		defer func() {
			close(r.csv)
			r.csvWG.Wait()
		}()
	}

	ticker := time.NewTicker(r.opts.Interval)
	defer ticker.Stop()

	for seq := 1; r.opts.Count == 0 || seq <= r.opts.Count; seq++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		r.pingOnce(ctx, seq)

		if r.opts.Count > 0 && seq == r.opts.Count {
			break
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}

	return nil
}

func (r *Runner) printIntro() {
	if net.ParseIP(r.host) == nil {
		fmt.Printf(msg(r.opts.Language).introDomain, r.host, r.ipType, r.chosenIP, r.port)
	} else {
		fmt.Printf(msg(r.opts.Language).introIP, r.host, r.port)
	}

	if r.opts.VerboseMode && len(r.allIPs) > 1 {
		fmt.Printf(msg(r.opts.Language).resolvedIPs, r.host)
		for i, ip := range r.allIPs {
			if ip.To4() != nil {
				fmt.Printf("  [%d] IPv4: %s\n", i+1, ip.String())
			} else {
				fmt.Printf("  [%d] IPv6: %s\n", i+1, ip.String())
			}
		}
		fmt.Printf(msg(r.opts.Language).usingIP, r.chosenIP)
	}
}

func (r *Runner) resolve(ctx context.Context) error {
	if ip := net.ParseIP(r.host); ip != nil {
		isV4 := ip.To4() != nil
		if r.opts.UseIPv4 && !isV4 {
			return fmt.Errorf(msg(r.opts.Language).notIPv4, r.host)
		}
		if r.opts.UseIPv6 && isV4 {
			return fmt.Errorf(msg(r.opts.Language).notIPv6, r.host)
		}
		r.allIPs = []net.IP{ip}
		r.chooseIP(ip)
		return nil
	}

	dnsCtx, cancel := context.WithTimeout(ctx, r.opts.DNSTimeout)
	defer cancel()

	res := net.Resolver{}
	dnsServerAddr := ""
	if strings.TrimSpace(r.opts.DNSServer) != "" {
		var err error
		dnsServerAddr, err = normalizeDNSServer(r.opts.DNSServer, r.opts.Language)
		if err != nil {
			return fmt.Errorf(msg(r.opts.Language).invalidDNSServer, err)
		}

		dialer := &net.Dialer{Timeout: r.opts.DNSTimeout}
		res = net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, dnsServerAddr)
			},
		}
	}

	ipAddrs, err := res.LookupIPAddr(dnsCtx, r.host)
	if err != nil {
		if dnsServerAddr != "" {
			return fmt.Errorf(msg(r.opts.Language).resolveFailedWithDNS, dnsServerAddr, r.host, err)
		}
		return fmt.Errorf(msg(r.opts.Language).resolveFailed, r.host, err)
	}
	if len(ipAddrs) == 0 {
		return fmt.Errorf(msg(r.opts.Language).noIPAddress, r.host)
	}

	r.allIPs = make([]net.IP, 0, len(ipAddrs))
	for _, a := range ipAddrs {
		r.allIPs = append(r.allIPs, a.IP)
	}

	var chosen net.IP
	if r.opts.UseIPv4 {
		for _, ip := range r.allIPs {
			if ip.To4() != nil {
				chosen = ip
				break
			}
		}
		if chosen == nil {
			return fmt.Errorf(msg(r.opts.Language).noIPv4, r.host)
		}
	} else if r.opts.UseIPv6 {
		for _, ip := range r.allIPs {
			if ip.To4() == nil {
				chosen = ip
				break
			}
		}
		if chosen == nil {
			return fmt.Errorf(msg(r.opts.Language).noIPv6, r.host)
		}
	} else {
		for _, ip := range r.allIPs {
			if ip.To4() != nil {
				chosen = ip
				break
			}
		}
		if chosen == nil {
			for _, ip := range r.allIPs {
				if ip.To4() == nil {
					chosen = ip
					break
				}
			}
		}
		if chosen == nil {
			return fmt.Errorf(msg(r.opts.Language).noUsableIP, r.host)
		}
	}

	r.chooseIP(chosen)
	return nil
}

func (r *Runner) chooseIP(ip net.IP) {
	if ip.To4() != nil {
		r.ipType = "IPv4"
	} else {
		r.ipType = "IPv6"
	}
	r.chosenIP = ip.String()
}

func (r *Runner) pingOnce(ctx context.Context, seq int) {
	dialCtx, cancel := context.WithTimeout(ctx, r.opts.Timeout)
	defer cancel()

	start := time.Now()
	addr := net.JoinHostPort(r.chosenIP, r.port)

	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	rtt := time.Since(start)

	if ctx.Err() != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return
	}

	success := err == nil
	r.stats.Update(rtt, success)

	ts := time.Now().UTC().Format(time.RFC3339Nano)
	prefix := ""
	if r.opts.ShowTimestamp {
		prefix = "[" + formatDisplayTimestamp(time.Now()) + "] "
	}

	if !success {
		fmt.Print(errorText(fmt.Sprintf(msg(r.opts.Language).connectFailed, prefix, r.chosenIP, r.port, seq, err), r.opts.ColorOutput))
		if r.opts.VerboseMode {
			fmt.Printf(msg(r.opts.Language).failedDetails, prefix, durMS(rtt), addr)
		}
		sendCSVRow(r.csv, []string{
			ts,
			strconv.Itoa(seq),
			r.host,
			r.chosenIP,
			r.port,
			fmt.Sprintf("%.2f", durMS(rtt)),
			"false",
			fmt.Sprintf("%v", err),
			"",
		})
		return
	}
	defer func() {
		if cerr := conn.Close(); cerr != nil && r.opts.VerboseMode {
			fmt.Printf(msg(r.opts.Language).closeError, cerr)
		}
	}()

	localAddr := conn.LocalAddr().String()

	fmt.Print(successText(fmt.Sprintf(msg(r.opts.Language).response, prefix, r.chosenIP, r.port, seq, durMS(rtt)), r.opts.ColorOutput))
	if r.opts.VerboseMode {
		fmt.Printf(msg(r.opts.Language).successDetails, prefix, localAddr, addr)
	}

	sendCSVRow(r.csv, []string{
		ts,
		strconv.Itoa(seq),
		r.host,
		r.chosenIP,
		r.port,
		fmt.Sprintf("%.2f", durMS(rtt)),
		"true",
		"",
		localAddr,
	})
}

// =====================
// CSV writer
// =====================

func startCSVWriter(path string, wg *sync.WaitGroup, flushEvery int, flushTick time.Duration, lang string) chan []string {
	if flushEvery <= 0 {
		flushEvery = defaultCSVFlushEvery
	}
	if flushTick <= 0 {
		flushTick = defaultCSVFlushTick
	}

	ch := make(chan []string, 256)
	wg.Add(1)

	go func(ch <-chan []string) {
		defer wg.Done()

		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, msg(lang).csvOpenError, path, err)
			for range ch {
			}
			return
		}
		defer func() {
			_ = f.Sync()
			if cerr := f.Close(); cerr != nil {
				fmt.Fprintf(os.Stderr, msg(lang).csvCloseError, cerr)
			}
		}()

		w := csv.NewWriter(f)

		repl := strings.NewReplacer("\n", " ", "\r", " ")
		flush := func() {
			w.Flush()
			if err := w.Error(); err != nil {
				fmt.Fprintf(os.Stderr, msg(lang).csvFlushError, err)
			}
		}

		if fi, err := f.Stat(); err == nil && fi.Size() == 0 {
			if err := w.Write([]string{"timestamp", "seq", "host", "ip", "port", "elapsed_ms", "success", "error", "local_addr"}); err != nil {
				fmt.Fprintf(os.Stderr, msg(lang).csvHeaderError, err)
			}
			flush()
		}

		t := time.NewTicker(flushTick)
		defer t.Stop()

		rowCount := 0
		for {
			select {
			case row, ok := <-ch:
				if !ok {
					flush()
					return
				}

				for i, v := range row {
					v = repl.Replace(v)
					row[i] = protectCSVFormula(v)
				}

				if err := w.Write(row); err != nil {
					fmt.Fprintf(os.Stderr, msg(lang).csvWriteError, err)
					continue
				}
				rowCount++
				if rowCount%flushEvery == 0 {
					flush()
				}

			case <-t.C:
				flush()
			}
		}
	}(ch)

	return ch
}

func protectCSVFormula(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t':
		return "'" + s
	default:
		return s
	}
}

func sendCSVRow(ch chan<- []string, row []string) {
	if ch == nil {
		return
	}
	select {
	case ch <- row:
	default:
	}
}

// =====================
// CLI / parsing
// =====================

func setupFlags(opts *Options) {
	flag.Usage = func() { printHelp(normalizeLanguage(opts.Language)) }

	flag.BoolVar(&opts.UseIPv4, "4", false, "")
	flag.BoolVar(&opts.UseIPv4, "ipv4", false, "")
	flag.BoolVar(&opts.UseIPv6, "6", false, "")
	flag.BoolVar(&opts.UseIPv6, "ipv6", false, "")

	flag.IntVar(&opts.Count, "n", 0, "")
	flag.IntVar(&opts.Count, "count", 0, "")

	intervalMS := flag.Int("t", 1000, "")
	flag.IntVar(intervalMS, "interval", 1000, "")

	timeoutMS := flag.Int("w", 1000, "")
	flag.IntVar(timeoutMS, "timeout", 1000, "")

	dnsTimeoutMS := flag.Int("dns-timeout", 1500, "")
	flag.StringVar(&opts.DNSServer, "dns-server", "", "")

	flag.IntVar(&opts.Port, "p", defaultPort, "")
	flag.IntVar(&opts.Port, "port", defaultPort, "")

	flag.BoolVar(&opts.ColorOutput, "c", false, "")
	flag.BoolVar(&opts.ColorOutput, "color", false, "")

	flag.BoolVar(&opts.VerboseMode, "v", false, "")
	flag.BoolVar(&opts.VerboseMode, "verbose", false, "")

	flag.BoolVar(&opts.ShowTimestamp, "D", false, "")
	flag.BoolVar(&opts.ShowTimestamp, "timestamp", false, "")

	flag.BoolVar(&opts.CSVAuto, "o", false, "")
	flag.BoolVar(&opts.CSVAuto, "csv", false, "")
	flag.IntVar(&opts.CSVFlushEvery, "csv-flush-every", defaultCSVFlushEvery, "")
	csvFlushTickMS := flag.Int("csv-flush-tick", int(defaultCSVFlushTick/time.Millisecond), "")

	flag.BoolVar(&opts.ShowVersion, "V", false, "")
	flag.BoolVar(&opts.ShowVersion, "version", false, "")
	flag.BoolVar(&opts.ShowHelp, "h", false, "")
	flag.BoolVar(&opts.ShowHelp, "help", false, "")
	flag.StringVar(&opts.Language, "lang", defaultLanguage(), "")
	flag.StringVar(&opts.Language, "language", defaultLanguage(), "")

	flag.Parse()
	opts.Language = normalizeLanguage(opts.Language)

	opts.Interval = time.Duration(*intervalMS) * time.Millisecond
	opts.Timeout = time.Duration(*timeoutMS) * time.Millisecond
	opts.DNSTimeout = time.Duration(*dnsTimeoutMS) * time.Millisecond
	opts.CSVFlushTick = time.Duration(*csvFlushTickMS) * time.Millisecond
}

func applyDefaults(opts *Options) {
	if opts.CSVFlushEvery <= 0 {
		opts.CSVFlushEvery = defaultCSVFlushEvery
	}
	if opts.CSVFlushTick <= 0 {
		opts.CSVFlushTick = defaultCSVFlushTick
	}
}

func isValidPort(n int) bool {
	return n >= 1 && n <= 65535
}

func validateOptions(opts *Options) error {
	if opts.UseIPv4 && opts.UseIPv6 {
		return errors.New(msg(opts.Language).ipv4IPv6Conflict)
	}
	if opts.Interval <= 0 {
		return errors.New(msg(opts.Language).intervalPositive)
	}
	if opts.Timeout <= 0 {
		return errors.New(msg(opts.Language).timeoutPositive)
	}
	if opts.DNSTimeout <= 0 {
		return errors.New(msg(opts.Language).dnsTimeoutPositive)
	}
	if strings.TrimSpace(opts.DNSServer) != "" {
		if _, err := normalizeDNSServer(opts.DNSServer, opts.Language); err != nil {
			return fmt.Errorf(msg(opts.Language).invalidDNSServer, err)
		}
	}
	if !isValidPort(opts.Port) {
		return errors.New(msg(opts.Language).portRange)
	}
	return nil
}

func normalizeDNSServer(raw string, lang string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}

	host, port := splitHostMaybeWithPort(raw)
	if host == "" {
		host = raw
	}

	if net.ParseIP(host) == nil {
		return "", fmt.Errorf(msg(lang).dnsHostMustBeIP, host)
	}

	if port == "" {
		port = "53"
	}

	portNum, err := strconv.Atoi(port)
	if err != nil || !isValidPort(portNum) {
		return "", errors.New(msg(lang).dnsPortRange)
	}

	return net.JoinHostPort(host, port), nil
}

func parseTarget(opts *Options, args []string) (host string, port string, err error) {
	if len(args) < 1 {
		return "", "", errors.New(msg(opts.Language).missingHost)
	}

	rawHost := strings.TrimSpace(args[0])
	h, p := splitHostMaybeWithPort(rawHost)

	if len(args) >= 2 {
		// allow passing ":1234" or "1234" as the second argument; trim whitespace
		p = strings.TrimSpace(args[1])
		p = strings.TrimPrefix(p, ":")
	}

	if p == "" {
		p = strconv.Itoa(opts.Port)
	}

	portNum, e := strconv.Atoi(p)
	if e != nil || !isValidPort(portNum) {
		return "", "", errors.New(msg(opts.Language).portRange)
	}

	return h, p, nil
}

func splitHostMaybeWithPort(s string) (host string, port string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}

	if strings.HasPrefix(s, "[") {
		if h, p, err := net.SplitHostPort(s); err == nil {
			return h, p
		}
		if strings.HasSuffix(s, "]") {
			return strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), ""
		}
		return s, ""
	}

	if strings.Count(s, ":") == 1 {
		if h, p, err := net.SplitHostPort(s); err == nil {
			return h, p
		}
		return s, ""
	}

	return s, ""
}

// =====================
// Output / helpers
// =====================

type messages struct {
	introDomain          string
	introIP              string
	resolvedIPs          string
	usingIP              string
	notIPv4              string
	notIPv6              string
	invalidDNSServer     string
	resolveFailedWithDNS string
	resolveFailed        string
	noIPAddress          string
	noIPv4               string
	noIPv6               string
	noUsableIP           string
	connectFailed        string
	failedDetails        string
	closeError           string
	response             string
	successDetails       string
	ipv4IPv6Conflict     string
	intervalPositive     string
	timeoutPositive      string
	dnsTimeoutPositive   string
	portRange            string
	dnsHostMustBeIP      string
	dnsPortRange         string
	missingHost          string
	versionLine          string
	summaryHeader        string
	summaryCounts        string
	summaryRTT           string
	summaryJitter        string
	errorPrefix          string
	interrupted          string
	csvOpenError         string
	csvCloseError        string
	csvFlushError        string
	csvHeaderError       string
	csvWriteError        string
}

var englishMessages = messages{
	introDomain:          "TCP Ping %s [%s - %s] on port %s\n",
	introIP:              "TCP Ping %s on port %s\n",
	resolvedIPs:          "All IP addresses resolved for %s:\n",
	usingIP:              "Using IP address: %s\n\n",
	notIPv4:              "address %s is not an IPv4 address",
	notIPv6:              "address %s is not an IPv6 address",
	invalidDNSServer:     "invalid DNS server address: %w",
	resolveFailedWithDNS: "failed with DNS server %s while resolving %s: %w",
	resolveFailed:        "failed to resolve %s: %w",
	noIPAddress:          "no IP address found for %s",
	noIPv4:               "no IPv4 address found for %s",
	noIPv6:               "no IPv6 address found for %s",
	noUsableIP:           "no usable IP address found for %s",
	connectFailed:        "%sTCP connection failed %s:%s: seq=%d error=%v\n",
	failedDetails:        "%s  Details: connection attempt took %.2fms, target %s\n",
	closeError:           "  error closing connection: %v\n",
	response:             "%sResponse from %s:%s: seq=%d time=%.2fms\n",
	successDetails:       "%s  Details: local address=%s, remote address=%s\n",
	ipv4IPv6Conflict:     "cannot use -4 and -6 at the same time",
	intervalPositive:     "interval must be greater than 0",
	timeoutPositive:      "timeout must be greater than 0",
	dnsTimeoutPositive:   "DNS timeout must be greater than 0",
	portRange:            "port must be an integer between 1 and 65535",
	dnsHostMustBeIP:      "DNS host must be an IP address: %s",
	dnsPortRange:         "DNS port must be an integer between 1 and 65535",
	missingHost:          "host argument is required\n\nUsage: tcping [options] <host> [port]\nTry 'tcping -h' for more information",
	versionLine:          "%s version %s\n",
	summaryHeader:        "\n\n--- TCP ping statistics for %s port %s ---\n",
	summaryCounts:        "Sent = %d, Received = %d, Lost = %d (%.1f%% loss)\n",
	summaryRTT:           "Round-trip time (RTT): min = %.2fms, max = %.2fms, avg = %.2fms\n",
	summaryJitter:        "Jitter: avg = %.2fms\n",
	errorPrefix:          "Error: %v\n",
	interrupted:          "\nOperation interrupted.\n",
	csvOpenError:         "failed to open CSV file %s: %v\n",
	csvCloseError:        "failed to close CSV file: %v\n",
	csvFlushError:        "CSV flush error: %v\n",
	csvHeaderError:       "failed to write CSV header: %v\n",
	csvWriteError:        "CSV write error: %v\n",
}

var chineseMessages = messages{
	introDomain:          "正在对 %s [%s - %s] 端口 %s 执行 TCP Ping\n",
	introIP:              "正在对 %s 端口 %s 执行 TCP Ping\n",
	resolvedIPs:          "域名 %s 解析到的所有IP地址:\n",
	usingIP:              "使用IP地址: %s\n\n",
	notIPv4:              "地址 %s 不是 IPv4 地址",
	notIPv6:              "地址 %s 不是 IPv6 地址",
	invalidDNSServer:     "DNS 服务器地址无效: %w",
	resolveFailedWithDNS: "通过 DNS 服务器 %s 解析 %s 失败: %w",
	resolveFailed:        "解析 %s 失败: %w",
	noIPAddress:          "未找到 %s 的 IP 地址",
	noIPv4:               "未找到 %s 的 IPv4 地址",
	noIPv6:               "未找到 %s 的 IPv6 地址",
	noUsableIP:           "未找到 %s 的可用 IP 地址",
	connectFailed:        "%sTCP连接失败 %s:%s: seq=%d 错误=%v\n",
	failedDetails:        "%s  详细信息: 连接尝试耗时 %.2fms, 目标 %s\n",
	closeError:           "  关闭连接时出错: %v\n",
	response:             "%s从 %s:%s 收到响应: seq=%d time=%.2fms\n",
	successDetails:       "%s  详细信息: 本地地址=%s, 远程地址=%s\n",
	ipv4IPv6Conflict:     "无法同时使用 -4 和 -6 标志",
	intervalPositive:     "间隔时间必须大于 0",
	timeoutPositive:      "超时时间必须大于 0",
	dnsTimeoutPositive:   "DNS 超时时间必须大于 0",
	portRange:            "端口号必须是 1 到 65535 之间的整数",
	dnsHostMustBeIP:      "DNS 主机必须是 IP 地址: %s",
	dnsPortRange:         "DNS 端口号必须是 1 到 65535 之间的整数",
	missingHost:          "需要提供主机参数\n\n用法: tcping [选项] <主机> [端口]\n尝试 'tcping -h' 获取更多信息",
	versionLine:          "%s 版本 %s\n",
	summaryHeader:        "\n\n--- 目标 %s 端口 %s 的 TCP ping 统计 ---\n",
	summaryCounts:        "已发送 = %d, 已接收 = %d, 丢失 = %d (%.1f%% 丢失)\n",
	summaryRTT:           "往返时间(RTT): 最小 = %.2fms, 最大 = %.2fms, 平均 = %.2fms\n",
	summaryJitter:        "抖动(Jitter): 平均 = %.2fms\n",
	errorPrefix:          "错误: %v\n",
	interrupted:          "\n操作被中断。\n",
	csvOpenError:         "无法打开 CSV 文件 %s: %v\n",
	csvCloseError:        "关闭 CSV 文件失败: %v\n",
	csvFlushError:        "CSV flush 错误: %v\n",
	csvHeaderError:       "写入 CSV header 失败: %v\n",
	csvWriteError:        "CSV 写入错误: %v\n",
}

func msg(lang string) messages {
	if normalizeLanguage(lang) == "zh" {
		return chineseMessages
	}
	return englishMessages
}

func defaultLanguage() string {
	for _, key := range []string{"TCPING_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		value := strings.TrimSpace(os.Getenv(key))
		if value != "" {
			return normalizeLanguage(value)
		}
	}
	return "en"
}

func normalizeLanguage(lang string) string {
	lang = strings.ToLower(strings.TrimSpace(lang))
	lang = strings.ReplaceAll(lang, "_", "-")
	if lang == "" || lang == "auto" {
		return defaultLanguageFromLocale()
	}
	if strings.HasPrefix(lang, "zh") || strings.Contains(lang, "chinese") || strings.Contains(lang, "中文") {
		return "zh"
	}
	return "en"
}

func defaultLanguageFromLocale() string {
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		value := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
		value = strings.ReplaceAll(value, "_", "-")
		if strings.HasPrefix(value, "zh") {
			return "zh"
		}
	}
	return "en"
}

func printHelp(lang string) {
	if normalizeLanguage(lang) == "zh" {
		fmt.Printf(`%s %s - TCP 连接测试工具

描述:
    %s 测试到目标主机和端口的 TCP 连接性。

用法:
    tcping [选项] <主机> [端口]      (默认端口: 80)

选项:
    -4, --ipv4                  强制使用 IPv4
    -6, --ipv6                  强制使用 IPv6
    -n, --count <次数>          发送请求次数 (默认: 无限)
    -p, --port <端口>           指定要连接的端口 (默认: 80)
    -t, --interval <毫秒>       请求间隔 (默认: 1000)
    -w, --timeout <毫秒>        连接超时 (默认: 1000)
        --dns-timeout <毫秒>    DNS 解析超时 (默认: 1500)
        --dns-server <地址>     指定 DNS 服务器 (如: 8.8.8.8 或 8.8.8.8:53)
    -c, --color                 启用彩色输出
    -v, --verbose               启用详细模式
    -D, --timestamp             显示时间戳 (yyyy-mm-dd hh:mm:ss)
    -o, --csv                   在当前目录生成 CSV 文件记录
        --csv-flush-every <N>   每 N 行 flush 一次 (默认: 50)
        --csv-flush-tick <毫秒> 定时 flush (默认: 1000)
        --lang <语言>           输出语言: auto, en, zh (默认: 根据环境自动选择)
    -V, --version               显示版本信息
    -h, --help                  显示帮助信息

示例:
    tcping google.com
    tcping google.com 443
    tcping google.com:443
    tcping -p 443 google.com
    tcping -4 -n 5 8.8.8.8 443
    tcping -w 2000 example.com 22
    tcping --dns-server 1.1.1.1 github.com 443
    tcping --lang en -c -v example.com 443

`, programName, version, programName)
		return
	}

	fmt.Printf(`%s %s - TCP connection testing tool

Description:
    %s tests TCP connectivity to a target host and port.

Usage:
    tcping [options] <host> [port]      (default port: 80)

Options:
    -4, --ipv4                  Force IPv4
    -6, --ipv6                  Force IPv6
    -n, --count <count>         Number of requests to send (default: unlimited)
    -p, --port <port>           Port to connect to (default: 80)
    -t, --interval <ms>         Request interval in milliseconds (default: 1000)
    -w, --timeout <ms>          Connection timeout in milliseconds (default: 1000)
        --dns-timeout <ms>      DNS lookup timeout in milliseconds (default: 1500)
        --dns-server <address>  DNS server to use (for example: 8.8.8.8 or 8.8.8.8:53)
    -c, --color                 Enable colored output
    -v, --verbose               Enable verbose mode
    -D, --timestamp             Show timestamps (yyyy-mm-dd hh:mm:ss)
    -o, --csv                   Generate a CSV log file in the current directory
        --csv-flush-every <N>   Flush after every N rows (default: 50)
        --csv-flush-tick <ms>   Flush periodically in milliseconds (default: 1000)
        --lang <language>       Output language: auto, en, zh (default: auto-detect from environment)
    -V, --version               Show version information
    -h, --help                  Show this help message

Examples:
    tcping google.com
    tcping google.com 443
    tcping google.com:443
    tcping -p 443 google.com
    tcping -4 -n 5 8.8.8.8 443
    tcping -w 2000 example.com 22
    tcping --dns-server 1.1.1.1 github.com 443
    tcping --lang zh -c -v example.com 443

`, programName, version, programName)
}
func printVersion(lang string) {
	fmt.Printf(msg(lang).versionLine, programName, version)
	fmt.Println(copyright)
}

func printSummary(stats *Statistics, verbose bool, displayHost, port string, lang string) {
	s := stats.Snapshot()

	fmt.Printf(msg(lang).summaryHeader, displayHost, port)
	if s.Sent == 0 {
		return
	}

	lossRate := float64(s.Sent-s.Received) / float64(s.Sent) * 100
	fmt.Printf(msg(lang).summaryCounts, s.Sent, s.Received, s.Sent-s.Received, lossRate)

	if s.Received > 0 {
		fmt.Printf(msg(lang).summaryRTT,
			durMS(s.Min), durMS(s.Max), durMS(s.Avg))
		if verbose {
			fmt.Printf(msg(lang).summaryJitter, durMS(s.JitterAvg))
		}
	}
}

func colorText(text, colorCode string, useColor bool) string {
	if !useColor {
		return text
	}
	return "\033[" + colorCode + "m" + text + "\033[0m"
}

func successText(text string, useColor bool) string { return colorText(text, "32", useColor) }
func errorText(text string, useColor bool) string   { return colorText(text, "31", useColor) }

func sanitizeFilename(s string) string {
	if s == "" {
		return "unknown"
	}
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') ||
			(r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if out := b.String(); out != "" {
		return out
	}
	return "unknown"
}

func durMS(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000.0
}

func formatDisplayTimestamp(t time.Time) string {
	// Format required: yyyy-mm-dd hh:mm:ss
	return t.Format("2006-01-02 15:04:05")
}

// =====================
// main
// =====================

func main() {
	opts := &Options{}
	setupFlags(opts)

	if opts.ShowHelp {
		printHelp(opts.Language)
		os.Exit(0)
	}
	if opts.ShowVersion {
		printVersion(opts.Language)
		os.Exit(0)
	}

	applyDefaults(opts)
	if err := validateOptions(opts); err != nil {
		fmt.Fprintf(os.Stderr, msg(opts.Language).errorPrefix, err)
		os.Exit(1)
	}

	host, port, err := parseTarget(opts, flag.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, msg(opts.Language).errorPrefix, err)
		os.Exit(1)
	}

	r := NewRunner(opts, host, port)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(interrupt)

	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	var runErr error
	select {
	case <-interrupt:
		fmt.Print(msg(opts.Language).interrupted)
		cancel()
		runErr = <-done
	case runErr = <-done:
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			fmt.Fprintf(os.Stderr, msg(opts.Language).errorPrefix, runErr)
		}
	}

	// Print summary only when it is meaningful:
	// - normal completion
	// - cancellation with at least one attempt sent
	if runErr == nil || (errors.Is(runErr, context.Canceled) && r.SentCount() > 0) {
		r.PrintSummary()
	}

	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		os.Exit(1)
	}
}
