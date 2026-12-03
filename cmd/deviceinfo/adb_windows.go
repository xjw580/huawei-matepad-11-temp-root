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

type adbDevice struct {
	serial      string
	state       string
	model       string
	transportID string
}

func (device adbDevice) label() string {
	label := device.serial
	if device.model != "" {
		label = device.model + "（" + device.serial + "）"
	}
	if device.state != "device" {
		label += " [" + device.state + "]"
	}
	return label
}

type deviceScan struct {
	devices       []adbDevice
	selectedIndex int
	info          string
}

func scanDeviceInfo(ctx context.Context, previous adbDevice) (deviceScan, error) {
	result := deviceScan{selectedIndex: -1}
	adb, err := exec.LookPath("adb")
	if err != nil {
		return result, errors.New("未找到 adb，请将 Android Platform-Tools 加入 PATH。")
	}

	listing, err := runADB(ctx, adb, "devices", "-l")
	if err != nil {
		return result, fmt.Errorf("无法获取 ADB 设备列表。\n%w", err)
	}
	result.devices = parseADBDevices(listing)
	result.selectedIndex = selectedDeviceIndex(result.devices, previous)
	if result.selectedIndex >= 0 {
		result.info, err = readDeviceInfo(ctx, adb, result.devices[result.selectedIndex])
	}
	return result, err
}

func parseADBDevices(listing string) []adbDevice {
	_, rows, _ := strings.Cut(listing, "List of devices attached")
	var devices []adbDevice
	for _, line := range strings.Split(rows, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		device := adbDevice{serial: fields[0], state: fields[1]}
		for _, field := range fields[2:] {
			key, value, _ := strings.Cut(field, ":")
			switch key {
			case "model":
				device.model = value
			case "transport_id":
				device.transportID = value
			}
		}
		devices = append(devices, device)
	}
	return devices
}

func selectedDeviceIndex(devices []adbDevice, previous adbDevice) int {
	for i, device := range devices {
		if device.serial == previous.serial && device.transportID == previous.transportID {
			return i
		}
	}
	if len(devices) == 1 && previous.serial == "" {
		return 0
	}
	return -1
}

func readDeviceInfo(ctx context.Context, adb string, device adbDevice) (string, error) {
	switch device.state {
	case "device":
	case "unauthorized":
		return "", errors.New("请在所选设备上确认 USB 调试授权后刷新。")
	case "offline":
		return "", errors.New("所选设备处于离线状态，请重新连接后刷新。")
	default:
		return "", fmt.Errorf("所选设备当前无法读取，ADB 状态为 %q。", device.state)
	}
	selector, target := "-s", device.serial
	if device.transportID != "" {
		selector, target = "-t", device.transportID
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
	lines := []string{"序列号  " + device.serial}
	for _, field := range fields {
		args := append([]string{selector, target, "shell"}, field.args...)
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
