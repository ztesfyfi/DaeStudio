package daemon

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"daed-next/internal/compiler"
)

// LogEntry represents a structured daemon log line.
type LogEntry struct {
	Source  string `json:"source,omitempty"`
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// RuntimeStats holds live service status and traffic telemetry.
type RuntimeStats struct {
	Running         bool                       `json:"running"`
	CoreInstalled   bool                       `json:"coreInstalled"`
	CoreInstalling  bool                       `json:"coreInstalling"`
	CoreInstallStep string                     `json:"coreInstallStep,omitempty"`
	MockMode        bool                       `json:"mockMode"`
	PID             int                        `json:"pid"`
	UptimeSeconds   int64                      `json:"uptimeSeconds"`
	UploadBps       int64                      `json:"uploadBps"`
	DownloadBps     int64                      `json:"downloadBps"`
	TotalUpload     int64                      `json:"totalUpload"`
	TotalDownload   int64                      `json:"totalDownload"`
	MemoryMB        float64                    `json:"memoryMb"`
	ActiveConns     int                        `json:"activeConns"`
	ConfigPath      string                     `json:"configPath"`
	LastReloadedAt  string                     `json:"lastReloadedAt"`
	EndpointTraffic map[string]EndpointTraffic `json:"endpointTraffic,omitempty"`
}

// Manager supervises the dae kernel process (integrating natively with OpenWrt procd /etc/init.d/dae or systemd).
type Manager struct {
	mu             sync.Mutex
	daeBin         string
	configPath     string
	mockMode       bool
	running        bool
	pid            int
	startedAt      time.Time
	lastReloadedAt string
	cmd            *exec.Cmd
	logs           []LogEntry
	maxLogs        int
	logMinOffset   int64

	lastNetSample   time.Time
	lastRxBytes     int64
	lastTxBytes     int64
	lastUpBps       int64
	lastDownBps     int64
	totalRx         int64
	totalTx         int64
	tickSeq         int64
	traffic         *nodeTrafficTracker
	coreMu          sync.Mutex
	coreInstalling  bool
	coreInstallStep string
	consoleProgress bool
	geoMu           sync.Mutex
	geoUpdating     bool
	opMu            sync.Mutex
}

func NewManager(daeBin, configPath string, forceMock bool) *Manager {
	isMock := forceMock || runtime.GOOS != "linux"
	trimmedBin := strings.TrimSpace(daeBin)
	if trimmedBin == "" {
		trimmedBin = "dae"
	}
	m := &Manager{
		daeBin:     trimmedBin,
		configPath: configPath,
		mockMode:   isMock,
		maxLogs:    400,
		traffic:    newNodeTrafficTracker(),
	}
	if isMock {
		m.running = true
		m.pid = os.Getpid()
		m.startedAt = time.Now()
		m.lastReloadedAt = time.Now().Format(time.RFC3339)
		m.appendLog("info", "DaeStudio 已在本地开发模拟模式启动")
	} else {
		if binPath, ok := m.resolveDaeBin(); ok {
			m.daeBin = binPath
			_ = m.EnsureServiceScripts(binPath)
			if pid := detectDaePID(); pid > 0 {
				m.running = true
				m.pid = pid
				m.startedAt = detectProcStartTime(pid)
				m.appendLog("info", fmt.Sprintf("检测到运行中的 dae 进程 (PID=%d)，已自动接管监控", pid))
			} else {
				m.appendLog("info", fmt.Sprintf("DaeStudio 控制面已就绪 (内核路径: %s, 配置: %s)", binPath, configPath))
			}
		} else {
			m.appendLog("warn", fmt.Sprintf("尚未检测到 dae 内核 (%s)，可在面板概览页或「系统与日志」一键下载安装", trimmedBin))
		}
	}
	return m
}

// resolveDaeBin dynamically locates the dae executable so installing dae after DaeStudio starts
// works immediately without restarting the panel.
func (m *Manager) resolveDaeBin() (string, bool) {
	m.mu.Lock()
	configured := strings.TrimSpace(m.daeBin)
	m.mu.Unlock()
	if configured == "" {
		configured = "dae"
	}
	if path, err := exec.LookPath(configured); err == nil && path != "" {
		if st, statErr := os.Stat(path); statErr == nil && !st.IsDir() {
			return path, true
		}
	}
	if configured == "dae" || configured == "/usr/bin/dae" || configured == "/usr/local/bin/dae" {
		for _, cand := range []string{"/usr/bin/dae", "/usr/local/bin/dae"} {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
				return cand, true
			}
		}
	}
	return configured, false
}

// IsCoreInstalled reports whether a usable dae binary is currently present on disk (or mock mode is forced).
func (m *Manager) IsCoreInstalled() bool {
	if m.mockMode {
		return true
	}
	_, ok := m.resolveDaeBin()
	return ok
}

func isOpenWrtHost() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if _, err := os.Stat("/etc/openwrt_release"); err == nil {
		return true
	}
	if _, err := os.Stat("/etc/rc.common"); err == nil {
		return true
	}
	return false
}

func hasSystemdDaeUnit() bool {
	for _, p := range []string{
		"/etc/systemd/system/dae.service",
		"/lib/systemd/system/dae.service",
		"/usr/lib/systemd/system/dae.service",
	} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// EnsureServiceScripts automatically creates missing /etc/init.d/dae + /etc/config/dae on OpenWrt
// (or /etc/systemd/system/dae.service on systemd Linux) when using standard system binary paths.
func (m *Manager) EnsureServiceScripts(daeBinPath string) error {
	if m.mockMode || runtime.GOOS != "linux" {
		return nil
	}
	if daeBinPath != "/usr/bin/dae" && daeBinPath != "/usr/local/bin/dae" {
		return nil
	}
	_ = os.MkdirAll("/usr/share/dae", 0o755)
	_ = os.Chmod("/usr/share/dae", 0o755)
	_ = os.MkdirAll("/var/log/dae", 0o755)
	_ = os.Chmod("/var/log/dae", 0o755)

	if isOpenWrtHost() {
		if _, err := os.Stat("/etc/init.d/dae"); os.IsNotExist(err) {
			initScript := fmt.Sprintf(`#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1

PROG=%q

start_service() {
	config_load "dae"
	local enabled config_file log_maxbackups log_maxsize
	config_get_bool enabled "config" "enabled" "1"
	[ "$enabled" -eq "1" ] || return 0
	config_get config_file "config" "config_file" "/etc/dae/config.dae"
	config_get log_maxbackups "config" "log_maxbackups" "1"
	config_get log_maxsize "config" "log_maxsize" "5"

	[ -e /sys/kernel/btf/vmlinux ] || return 1
	[ -x "$PROG" ] || return 1
	[ -f "$config_file" ] || return 1
	mkdir -p /var/log/dae
	chmod 0600 "$config_file" 2>/dev/null || true

	procd_open_instance "dae"
	procd_set_param command "$PROG" run -c "$config_file" --logfile /var/log/dae/dae.log --logfile-maxbackups "$log_maxbackups" --logfile-maxsize "$log_maxsize"
	procd_set_param limits memlock="unlimited" nofile="1048576 1048576"
	procd_set_param respawn
	procd_close_instance
}

reload_service() {
	local pid
	if command -v pgrep >/dev/null 2>&1; then
		pid="$(pgrep -f "^$PROG run" | head -n1)"
	fi
	if [ -z "$pid" ] && command -v pidof >/dev/null 2>&1; then
		pid="$(pidof dae | awk '{print $1}')"
	fi
	if [ -n "$pid" ]; then
		"$PROG" reload "$pid"
	else
		restart
	fi
}
`, daeBinPath)
			if err := writeSyncedFile("/etc/init.d/dae", strings.NewReader(initScript), 0o755, 64<<10); err != nil {
				return fmt.Errorf("自动创建 /etc/init.d/dae 失败: %w", err)
			}
			_, _ = runCommand(5*time.Second, "/etc/init.d/dae", "enable")
			m.appendLog("info", "已自动补齐 OpenWrt /etc/init.d/dae 自启服务脚本")
		}

		_, statErr := os.Lstat("/etc/config/dae")
		if statErr != nil && !os.IsNotExist(statErr) {
			return statErr
		}
		if os.IsNotExist(statErr) {
			uciCfg := fmt.Sprintf("config dae 'config'\n\toption enabled '1'\n\toption config_file '%s'\n\toption log_maxbackups '1'\n\toption log_maxsize '5'\n", m.configPath)
			if err := WritePrivateFile("/etc/config/dae", []byte(uciCfg)); err != nil {
				return fmt.Errorf("自动创建 /etc/config/dae 失败: %w", err)
			}
		}
		return nil
	}

	if !hasSystemdDaeUnit() {
		if _, err := exec.LookPath("systemctl"); err == nil {
			unit := fmt.Sprintf(`[Unit]
Description=dae Transparent Proxy Kernel
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStartPre=/bin/sh -c 'test -e /sys/kernel/btf/vmlinux'
ExecStart=%s run --disable-timestamp -c %s
ExecReload=%s reload $MAINPID
Restart=on-failure
RestartSec=3s
LimitNPROC=512
LimitNOFILE=1048576
LimitMEMLOCK=infinity

[Install]
WantedBy=multi-user.target
`, daeBinPath, m.configPath, daeBinPath)
			if err := WritePublicFile("/etc/systemd/system/dae.service", []byte(unit)); err == nil {
				_, _ = runCommand(8*time.Second, "systemctl", "daemon-reload")
				_, _ = runCommand(8*time.Second, "systemctl", "enable", "dae")
				m.appendLog("info", "已自动补齐 systemd dae.service 自启服务单元")
			}
		}
	}
	return nil
}

func flushSystemDNSCache() {
	if runtime.GOOS != "linux" {
		return
	}
	if _, err := exec.LookPath("killall"); err == nil {
		_, _ = runCommand(3*time.Second, "killall", "-HUP", "dnsmasq")
	}
}

func (m *Manager) ConfigPath() string {
	return m.configPath
}

func (m *Manager) WriteConfigFile(cfg string) error {
	if err := os.MkdirAll(filepath.Dir(m.configPath), 0o755); err != nil {
		return err
	}
	return WritePrivateFile(m.configPath, []byte(cfg))
}

// WritePrivateFile atomically replaces a configuration or state file while preserving symlinks.
func WritePrivateFile(path string, data []byte) error {
	targetPath := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil && resolved != "" {
		targetPath = resolved
	}
	f, err := os.CreateTemp(filepath.Dir(targetPath), ".daestudio-write-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), targetPath)
}

func runCommand(limit time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return out, fmt.Errorf("执行 %s 超时（%s）", filepath.Base(name), limit)
	}
	return out, err
}

func (m *Manager) Validate(cfg string) (bool, string) {
	path, err := m.stageConfig(cfg)
	if err != nil {
		return false, err.Error()
	}
	defer os.Remove(path)
	return m.validateStaged(cfg, path)
}
func (m *Manager) configTarget() (string, error) {
	info, err := os.Lstat(m.configPath)
	if os.IsNotExist(err) {
		return m.configPath, nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return filepath.EvalSymlinks(m.configPath)
	}
	return m.configPath, nil
}
func (m *Manager) stageConfig(cfg string) (string, error) {
	target, e := m.configTarget()
	if e != nil {
		return "", e
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	file, e := os.CreateTemp(dir, ".daestudio-validate-*.dae")
	if e != nil {
		return "", e
	}
	// Explicitly restrict permissions before dae validates this temporary config.
	if e = file.Chmod(0600); e != nil {
		file.Close()
		os.Remove(file.Name())
		return "", e
	}
	if _, e = file.WriteString(cfg); e == nil {
		e = file.Sync()
	}
	closeErr := file.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		os.Remove(file.Name())
		return "", e
	}
	return file.Name(), nil
}
func (m *Manager) validateStaged(cfg, path string) (bool, string) {
	errs := compiler.ValidateSyntax(cfg)
	if len(errs) > 0 {
		msg := strings.Join(errs, "\n")
		m.appendLog("error", "配置静态结构校验失败: "+msg)
		return false, msg
	}
	if m.mockMode {
		m.appendLog("info", "配置语法校验通过 (Static & DSL Validator OK)")
		return true, "配置语法与路由结构校验通过"
	}

	binPath, found := m.resolveDaeBin()
	if !found {
		msg := fmt.Sprintf("未检测到 dae 内核 (%s)，请先在面板概览页或「系统与日志 -> dae 内核管理」一键下载安装内核", binPath)
		m.appendLog("error", msg)
		return false, msg
	}

	out, err := runCommand(45*time.Second, binPath, "validate", "-c", path)
	outputStr := strings.TrimSpace(string(out))
	if err != nil {
		msg := err.Error()
		if outputStr != "" {
			msg += ": " + outputStr
		}
		m.appendLog("error", "dae validate 校验未通过: "+msg)
		return false, msg
	}
	m.appendLog("info", "dae validate 内核级配置语法校验通过")
	if outputStr == "" {
		outputStr = "dae validate 内核级配置语法校验通过"
	}
	return true, outputStr
}

// ApplyConfig validates before publishing the candidate and restores the prior
// on-disk file if the core rejects the operation. A single writer calls it.
func (m *Manager) ApplyConfig(cfg string, apply, abortConnections bool) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	staged, e := m.stageConfig(cfg)
	if e != nil {
		return e
	}
	defer os.Remove(staged)
	ok, msg := m.validateStaged(cfg, staged)
	if !ok {
		return fmt.Errorf("配置校验未通过: %s", msg)
	}
	previous, err := os.ReadFile(m.configPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	hadPrevious := err == nil
	target, e := m.configTarget()
	if e != nil {
		return e
	}
	if e := os.Chmod(staged, 0600); e != nil {
		return e
	}
	if err := os.Rename(staged, target); err != nil {
		return err
	}
	if !apply {
		return nil
	}

	if m.mockMode {
		return m.startCurrentConfig()
	}
	wasRunning := false
	if pid := detectDaePID(); pid > 0 {
		wasRunning = true
		err = m.reloadCurrentConfig(pid, abortConnections)
	} else {
		err = m.startCurrentConfig()
	}
	if err == nil {
		return nil
	}

	var rollbackErr error
	if hadPrevious {
		rollbackErr = m.WriteConfigFile(string(previous))
	} else {
		rollbackErr = os.Remove(m.configPath)
	}
	if rollbackErr != nil {
		return errors.Join(err, fmt.Errorf("恢复上一份配置失败: %w", rollbackErr))
	}
	if wasRunning && hadPrevious && detectDaePID() == 0 {
		_ = m.startCurrentConfig()
	}
	m.appendLog("warn", "应用失败，已恢复上一份配置文件")
	return fmt.Errorf("%w（已恢复上一份配置文件）", err)
}

func (m *Manager) Start(cfg string) error {
	return m.ApplyConfig(cfg, true, false)
}

func (m *Manager) startCurrentConfig() error {
	if err := m.requireBTF(); err != nil {
		return err
	}

	if m.mockMode {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.running = true
		m.pid = os.Getpid()
		if m.startedAt.IsZero() {
			m.startedAt = time.Now()
		}
		m.lastReloadedAt = time.Now().Format(time.RFC3339)
		m.appendLogUnlocked("info", "配置已应用 (Mock Engine)")
		return nil
	}

	binPath, found := m.resolveDaeBin()
	if !found {
		return fmt.Errorf("未检测到 dae 内核 (%s)，请先一键下载安装内核", binPath)
	}
	_ = m.EnsureServiceScripts(binPath)

	if _, err := os.Stat("/etc/init.d/dae"); err == nil {
		if _, uciLookErr := exec.LookPath("uci"); uciLookErr == nil {
			for _, args := range [][]string{{"set", "dae.config.enabled=1"}, {"set", "dae.config.config_file=" + m.configPath}, {"commit", "dae"}} {
				out, uciErr := runCommand(5*time.Second, "uci", args...)
				if uciErr != nil {
					return fmt.Errorf("更新 dae 服务设置失败: %w %s", uciErr, strings.TrimSpace(string(out)))
				}
			}
		}
		out, err := runCommand(50*time.Second, "/etc/init.d/dae", "start")
		if err != nil {
			return fmt.Errorf("启动 dae 失败: %w %s", err, strings.TrimSpace(string(out)))
		}
		for i := 0; i < 20; i++ {
			if pid := detectDaePID(); pid > 0 {
				m.recordRunning(pid)
				flushSystemDNSCache()
				return nil
			}
			time.Sleep(250 * time.Millisecond)
		}
		return fmt.Errorf("启动命令结束后未找到 dae 进程，请查看运行日志")
	}

	if !isOpenWrtHost() && hasSystemdDaeUnit() && m.configPath == "/etc/dae/config.dae" {
		if _, lookErr := exec.LookPath("systemctl"); lookErr == nil {
			out, err := runCommand(50*time.Second, "systemctl", "start", "dae")
			if err != nil {
				return fmt.Errorf("通过 systemd 启动 dae 失败: %w %s", err, strings.TrimSpace(string(out)))
			}
			for i := 0; i < 20; i++ {
				if pid := detectDaePID(); pid > 0 {
					m.recordRunning(pid)
					flushSystemDNSCache()
					return nil
				}
				time.Sleep(250 * time.Millisecond)
			}
			return fmt.Errorf("systemctl 启动结束后未找到 dae 进程，请查看运行日志")
		}
	}

	m.mu.Lock()
	cmd := exec.Command(binPath, "run", "-c", m.configPath)
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		m.appendLogUnlocked("error", "启动 dae 失败: "+err.Error())
		m.mu.Unlock()
		return err
	}

	m.cmd = cmd
	m.running = true
	m.pid = cmd.Process.Pid
	m.startedAt = time.Now()
	m.lastReloadedAt = time.Now().Format(time.RFC3339)
	m.appendLogUnlocked("info", fmt.Sprintf("dae 核心进程已启动 (PID=%d)", m.pid))
	m.mu.Unlock()
	flushSystemDNSCache()

	var ioWG sync.WaitGroup
	if stdout != nil {
		ioWG.Add(1)
		go func() {
			defer ioWG.Done()
			m.streamLogs(stdout)
		}()
	}
	if stderr != nil {
		ioWG.Add(1)
		go func() {
			defer ioWG.Done()
			m.streamLogs(stderr)
		}()
	}
	go func() {
		ioWG.Wait()
		err := cmd.Wait()
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.cmd == cmd {
			m.running = false
			m.pid = 0
			m.cmd = nil
			if err != nil {
				m.appendLogUnlocked("warn", "dae 进程退出: "+err.Error())
			} else {
				m.appendLogUnlocked("info", "dae 进程已正常停止")
			}
		}
	}()
	return nil
}

func (m *Manager) Stop() error {
	m.mu.Lock()
	if m.mockMode {
		m.running = false
		m.pid = 0
		m.appendLogUnlocked("info", "dae 服务已停止 (Mock Engine)")
		m.mu.Unlock()
		return nil
	}
	var childProc *os.Process
	if m.cmd != nil {
		childProc = m.cmd.Process
	}
	m.mu.Unlock()

	if _, err := os.Stat("/etc/init.d/dae"); err == nil {
		for _, args := range [][]string{{"set", "dae.config.enabled=0"}, {"commit", "dae"}} {
			if out, e := runCommand(5*time.Second, "uci", args...); e != nil {
				return fmt.Errorf("停用 dae: %w %s", e, out)
			}
		}
		if out, err := runCommand(15*time.Second, "/etc/init.d/dae", "stop"); err != nil {
			m.appendLog("warn", fmt.Sprintf("执行 init.d stop 返回异常: %v %s", err, strings.TrimSpace(string(out))))
		}
	} else if !isOpenWrtHost() && hasSystemdDaeUnit() {
		if _, lookErr := exec.LookPath("systemctl"); lookErr == nil {
			_, _ = runCommand(15*time.Second, "systemctl", "stop", "dae")
		}
	}
	if childProc != nil {
		_ = childProc.Signal(syscall.SIGTERM)
	} else if pid := detectDaePID(); pid > 0 {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Signal(syscall.SIGTERM)
		}
	}
	stillRunning := true
	for i := 0; i < 40; i++ {
		if detectDaePID() == 0 {
			stillRunning = false
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.running = stillRunning
	if !stillRunning {
		m.pid = 0
		m.appendLogUnlocked("info", "dae 核心服务已停止")
		return nil
	}
	m.appendLogUnlocked("error", "停止命令已执行，但检测到 dae 进程仍在运行")
	return fmt.Errorf("停止超时，dae 进程仍在运行")
}

func (m *Manager) Reload(cfg string) error {
	return m.ApplyConfig(cfg, true, false)
}

func (m *Manager) recordRunning(pid int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running || m.pid != pid {
		m.startedAt = detectProcStartTime(pid)
	}
	m.running = true
	m.pid = pid
	m.lastReloadedAt = time.Now().Format(time.RFC3339)
}

func (m *Manager) reloadCurrentConfig(pid int, abortConnections bool) error {
	binPath, found := m.resolveDaeBin()
	if !found {
		return fmt.Errorf("未检测到 dae 内核 (%s)", binPath)
	}
	args := []string{"reload", strconv.Itoa(pid)}
	if abortConnections {
		args = append(args, "--abort")
	}
	// dae reports its own reload deadline after about 60 seconds. Do not send
	// a second signal when the first command reports failure or is still busy.
	out, err := runCommand(68*time.Second, binPath, args...)
	if err != nil {
		detail := strings.TrimSpace(string(out))
		m.appendLog("error", fmt.Sprintf("dae 重载失败: %v %s", err, detail))
		return fmt.Errorf("dae 重载失败: %w %s", err, detail)
	}
	if !isDaeRunPID(pid) {
		return fmt.Errorf("dae 在重载后退出，请查看运行日志")
	}
	m.recordRunning(pid)
	flushSystemDNSCache()
	m.appendLog("info", fmt.Sprintf("dae 已确认重载完成 (PID=%d)", pid))
	return nil
}

func (m *Manager) SyncNodeEndpoints(targets []EndpointTarget) {
	if m.traffic != nil {
		m.traffic.SyncTargets(targets)
	}
}

func (m *Manager) Stats() RuntimeStats {
	coreInstalled := m.IsCoreInstalled()
	m.mu.Lock()
	if !m.mockMode {
		pid := detectDaePID()
		if pid > 0 {
			if !m.running || m.pid != pid {
				m.running = true
				m.pid = pid
				m.startedAt = detectProcStartTime(pid)
			}
		} else {
			m.running = false
			m.pid = 0
		}
	}

	var uptime int64
	if m.running && !m.startedAt.IsZero() {
		uptime = int64(time.Since(m.startedAt).Seconds())
	}

	upBps, downBps := m.sampleBandwidthUnlocked()
	running := m.running
	coreInstalling := m.coreInstalling
	coreInstallStep := m.coreInstallStep
	mockMode := m.mockMode
	pid := m.pid
	totalTx := m.totalTx
	totalRx := m.totalRx
	cfgPath := m.configPath
	lastReloaded := m.lastReloadedAt
	tickSeq := uint64(m.tickSeq)
	m.mu.Unlock()

	memMB := detectProcMemoryMB(pid)
	conns := detectActiveConns(running, mockMode, int64(tickSeq))
	var epTraffic map[string]EndpointTraffic
	if m.traffic != nil {
		epTraffic = m.traffic.Sample(running, mockMode, tickSeq)
	}

	return RuntimeStats{
		Running:         running,
		CoreInstalled:   coreInstalled,
		CoreInstalling:  coreInstalling,
		CoreInstallStep: coreInstallStep,
		MockMode:        mockMode,
		PID:             pid,
		UptimeSeconds:   uptime,
		UploadBps:       upBps,
		DownloadBps:     downBps,
		TotalUpload:     totalTx,
		TotalDownload:   totalRx,
		MemoryMB:        memMB,
		ActiveConns:     conns,
		ConfigPath:      cfgPath,
		LastReloadedAt:  lastReloaded,
		EndpointTraffic: epTraffic,
	}
}

func (m *Manager) Logs() []LogEntry {
	m.mu.Lock()
	internalLogs := make([]LogEntry, len(m.logs))
	copy(internalLogs, m.logs)
	ownStream := m.cmd != nil && m.running
	mock := m.mockMode
	m.mu.Unlock()

	if mock || ownStream {
		return internalLogs
	}
	fileLogs := CoreLogTail()
	return mergeRuntimeLogs(fileLogs, internalLogs)
}

func mergeRuntimeLogs(fileLogs, internalLogs []LogEntry) []LogEntry {
	if len(fileLogs) == 0 {
		return internalLogs
	}
	// Keep the entire current file tail even when the panel history is full.
	const responseLimit = 300
	remaining := responseLimit - len(fileLogs)
	if remaining < 1 && len(internalLogs) > 0 {
		return append(fileLogs, internalLogs...)
	}
	if remaining <= 0 {
		return fileLogs[len(fileLogs)-responseLimit:]
	}
	if len(internalLogs) > remaining {
		internalLogs = internalLogs[len(internalLogs)-remaining:]
	}
	return append(fileLogs, internalLogs...)
}

const coreLogPath = "/var/log/dae/dae.log"

func (m *Manager) ClearLogs() error {
	if !m.mockMode {
		m.mu.Lock()
		stream := m.cmd != nil && m.running
		m.mu.Unlock()
		if err := func() error {
			if stream {
				return nil
			}
			return truncateCoreLog()
		}(); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.logs = nil
	m.logMinOffset = 0
	m.appendLogUnlocked("info", "面板日志缓冲区已清空")
	m.mu.Unlock()
	return nil
}

func (m *Manager) sampleBandwidthUnlocked() (int64, int64) {
	m.tickSeq++
	if runtime.GOOS == "linux" {
		rx, tx, ok := readLinuxNetDev()
		now := time.Now()
		if ok {
			if !m.lastNetSample.IsZero() {
				dt := now.Sub(m.lastNetSample).Seconds()
				if dt < 0.8 {
					return m.lastUpBps, m.lastDownBps
				}
				downBps := int64(float64(rx-m.lastRxBytes) / dt)
				upBps := int64(float64(tx-m.lastTxBytes) / dt)
				if downBps < 0 {
					downBps = 0
				}
				if upBps < 0 {
					upBps = 0
				}
				m.lastRxBytes = rx
				m.lastTxBytes = tx
				m.lastUpBps = upBps
				m.lastDownBps = downBps
				m.lastNetSample = now
				m.totalRx += int64(float64(downBps) * dt)
				m.totalTx += int64(float64(upBps) * dt)
				return upBps, downBps
			}
			m.lastRxBytes = rx
			m.lastTxBytes = tx
			m.lastNetSample = now
			return 0, 0
		}
	}
	if !m.running {
		return 0, 0
	}
	t := float64(m.tickSeq)
	down := int64(820_000 + 640_000*math.Sin(t*0.45) + 290_000*math.Cos(t*1.1))
	up := int64(190_000 + 110_000*math.Cos(t*0.55) + 65_000*math.Sin(t*0.9))
	if down < 32_000 {
		down = 32_000
	}
	if up < 12_000 {
		up = 12_000
	}
	m.totalRx += down
	m.totalTx += up
	return up, down
}

func detectDaePID() int {
	if runtime.GOOS != "linux" {
		return 0
	}
	if b, err := os.ReadFile("/var/run/dae.pid"); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
			if isDaeRunPID(pid) {
				return pid
			}
		}
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	selfPID := os.Getpid()
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		if isDaeRunPID(pid) {
			return pid
		}
	}
	return 0
}

func isDaeRunPID(pid int) bool {
	// validate/reload also have comm=dae; only the long-running core accepts a reload.
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	args := strings.Split(string(cmdline), "\x00")
	return err == nil && len(args) > 2 && filepath.Base(args[0]) == "dae" && args[1] == "run"
}

func detectProcStartTime(pid int) time.Time {
	if info, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err == nil {
		return info.ModTime()
	}
	return time.Now()
}

func detectProcMemoryMB(pid int) float64 {
	if runtime.GOOS == "linux" && pid > 0 {
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid)); err == nil {
			fields := strings.Fields(string(b))
			if len(fields) >= 2 {
				rssPages, _ := strconv.ParseFloat(fields[1], 64)
				mb := (rssPages * float64(os.Getpagesize())) / 1024.0 / 1024.0
				return math.Round(mb*10) / 10
			}
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return math.Round((float64(ms.Alloc)/1024.0/1024.0)*10) / 10
}

func detectActiveConns(running, mock bool, seq int64) int {
	if runtime.GOOS == "linux" {
		if b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count"); err == nil {
			if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				return n
			}
		}
	}
	if !running {
		return 0
	}
	if mock {
		return 38 + int(seq%19)
	}
	return 0
}

func readLinuxNetDev() (int64, int64, bool) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0, false
	}
	wanIface := detectDefaultRouteIface()
	var rxTotal, txTotal int64
	for _, line := range strings.Split(string(b), "\n") {
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseInt(fields[0], 10, 64)
		tx, _ := strconv.ParseInt(fields[8], 10, 64)
		if wanIface != "" && iface == wanIface {
			return rx, tx, true
		}
		if isVirtualOrBridgeIface(iface) {
			continue
		}
		rxTotal += rx
		txTotal += tx
	}
	return rxTotal, txTotal, true
}

func detectDefaultRouteIface() string {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for i, line := range strings.Split(string(b), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		// Destination == 00000000 and RTF_UP (0x1) set
		if len(fields) >= 4 && fields[1] == "00000000" {
			flags, err := strconv.ParseUint(fields[3], 16, 32)
			if err == nil && (flags&0x1) != 0 {
				return fields[0]
			}
		}
	}
	return ""
}

func isVirtualOrBridgeIface(iface string) bool {
	if iface == "lo" {
		return true
	}
	for _, prefix := range []string{
		"docker", "veth", "br-", "dae", "virbr", "tun", "tap",
		"sit", "ip6", "gre", "erspan", "teql", "dummy", "ifb",
	} {
		if strings.HasPrefix(iface, prefix) {
			return true
		}
	}
	return false
}

func (m *Manager) streamLogs(r io.Reader) {
	if r == nil {
		return
	}
	br := bufio.NewReaderSize(r, 16*1024)
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			clean := strings.TrimRight(line, "\r\n")
			if len(clean) > 4096 {
				clean = clean[:4096] + "…"
			}
			entry := parseCoreLogLine(clean)
			m.mu.Lock()
			m.logs = append(m.logs, entry)
			if len(m.logs) > m.maxLogs {
				m.logs = m.logs[len(m.logs)-m.maxLogs:]
			}
			m.mu.Unlock()
		}
		if err != nil {
			break
		}
	}
}

func (m *Manager) appendLog(level, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.appendLogUnlocked(level, msg)
}

func (m *Manager) appendLogUnlocked(level, msg string) {
	entry := LogEntry{
		Source:  "panel",
		Time:    time.Now().Format("15:04:05"),
		Level:   level,
		Message: msg,
	}
	m.logs = append(m.logs, entry)
	if len(m.logs) > m.maxLogs {
		m.logs = m.logs[len(m.logs)-m.maxLogs:]
	}
	if m.consoleProgress {
		fmt.Printf("  [%s] %s\n", strings.ToUpper(level), msg)
	}
}

var coreLogLevelPattern = regexp.MustCompile(`(?i)(?:^|[\s\]])(TRACE|DEBUG|INFO|WARN(?:ING)?|ERROR|FATAL|PANIC)(?:[\s\[:]|$)`)
var coreLogTimePattern = regexp.MustCompile(`^\[(\d{4}-\d{2}-\d{2}[ T][^]]+)\]`)
var logANSI = regexp.MustCompile(`\x1b\[[0-9;]*m`)
var leadingCoreLevel = regexp.MustCompile(`(?i)^\[?(?:trace|debug|info|warning|warn|error|fatal|panic)\]?(:|\s|$)\s*`)

func parseCoreLogLine(line string) LogEntry {
	line = logANSI.ReplaceAllString(line, "")
	level := "info"
	low := strings.ToLower(line)
	if match := coreLogLevelPattern.FindStringSubmatch(line); len(match) > 1 {
		level = strings.ToLower(match[1])
	}
	for _, candidate := range []string{"trace", "debug", "info", "warning", "warn", "error", "fatal", "panic"} {
		if strings.Contains(low, "level="+candidate) || strings.Contains(low, `"level":"`+candidate+`"`) {
			level = candidate
			break
		}
	}
	switch level {
	case "warning":
		level = "warn"
	case "fatal", "panic":
		level = "error"
	case "trace":
		level = "debug"
	}
	stamp := "dae"
	if match := coreLogTimePattern.FindStringSubmatch(line); len(match) > 1 {
		stamp = match[1]
		line = strings.TrimSpace(line[len(match[0]):])
		line = leadingCoreLevel.ReplaceAllString(line, "")
	}
	return LogEntry{Source: "core", Time: stamp, Level: level, Message: line}
}
