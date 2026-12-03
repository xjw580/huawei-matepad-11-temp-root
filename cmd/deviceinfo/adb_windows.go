package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func readDeviceInfo(ctx context.Context) (string, error) {
	adb, err := exec.LookPath("adb")
	if err != nil {
		return "", errors.New("未找到 adb，请将 Android Platform-Tools 加入 PATH。")
	}

	serial, err := runADB(ctx, adb, "-d", "get-serialno")
	if err != nil {
		return "", fmt.Errorf("请连接一台 USB 设备并确认设备上的调试授权。\n%w", err)
	}
	if serial == "" || serial == "unknown" {
		return "", errors.New("无法读取设备序列号，请检查 USB 调试连接。")
	}

	fields := []struct {
		label string
		args  []string
	}{
		{"设备型号", []string{"getprop", "ro.product.model"}},
		{"产品名称", []string{"getprop", "ro.product.name"}},
		{"HarmonyOS 版本", []string{"getprop", "hw_sc.build.platform.version"}},
		{"系统构建号", []string{"getprop", "ro.build.display.id"}},
		{"内核版本", []string{"uname", "-r"}},
	}
	lines := []string{"序列号  " + serial}
	for _, field := range fields {
		args := append([]string{"-s", serial, "shell"}, field.args...)
		value, err := runADB(ctx, adb, args...)
		if err != nil {
			return "", fmt.Errorf("读取%s失败。\n%w", field.label, err)
		}
		if value == "" {
			value = "未提供"
		}
		lines = append(lines, field.label+"  "+value)
	}
	return strings.Join(lines, "\r\n"), nil
}

func runADB(ctx context.Context, adb string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, adb, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.WaitDelay = time.Second
	output, err := cmd.Output()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "", errors.New("等待 ADB 响应超时，请检查连接后重试。")
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if detail := strings.TrimSpace(string(exitErr.Stderr)); detail != "" {
				return "", errors.New(detail)
			}
		}
		return "", fmt.Errorf("ADB 命令执行失败。%w", err)
	}
	return strings.TrimSpace(string(output)), nil
}
