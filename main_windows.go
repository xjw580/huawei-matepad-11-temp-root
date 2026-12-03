package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lxn/walk"
	"github.com/lxn/walk/declarative"
)

func main() {
	const title = "Android 设备信息与提权流程"

	var window *walk.MainWindow
	var devicePicker *walk.ComboBox
	var ndkEdit *walk.LineEdit
	var cmakeEdit *walk.LineEdit
	var ninjaEdit *walk.LineEdit
	var refreshButton *walk.PushButton
	var rootButton *walk.PushButton
	var status *walk.Label
	var output *walk.TextEdit

	windowContext, cancelWindow := context.WithCancel(context.Background())
	defer cancelWindow()
	var closing sync.Mutex
	var devices []adbDevice

	setOutput := func(text string) {
		normalized := strings.ReplaceAll(text, "\r\n", "\n")
		output.SetText(strings.ReplaceAll(normalized, "\n", "\r\n"))
	}

	appendOutput := func(line string) {
		current := strings.ReplaceAll(output.Text(), "\r\n", "\n")
		if current != "" && !strings.HasSuffix(current, "\n") {
			current += "\n"
		}
		current += line + "\n"
		setOutput(current)
	}

	refresh := func() {
		var previous adbDevice
		if index := devicePicker.CurrentIndex(); index >= 0 && index < len(devices) {
			previous = devices[index]
		}
		refreshButton.SetEnabled(false)
		rootButton.SetEnabled(false)
		devicePicker.SetEnabled(false)
		status.SetText("正在读取设备信息…")
		setOutput("")

		go func() {
			ctx, cancel := context.WithTimeout(windowContext, 15*time.Second)
			defer cancel()
			result, err := scanDeviceInfo(ctx, previous)

			closing.Lock()
			defer closing.Unlock()
			if windowContext.Err() != nil {
				return
			}
			window.Synchronize(func() {
				if windowContext.Err() != nil {
					return
				}
				defer refreshButton.SetEnabled(true)
				devices = result.devices
				labels := make([]string, len(devices))
				for i, device := range devices {
					labels[i] = device.label()
				}
				devicePicker.SetModel(labels)
				devicePicker.SetCurrentIndex(result.selectedIndex)
				devicePicker.SetEnabled(len(devices) > 0)

				switch {
				case err != nil:
					status.SetText("读取失败")
					setOutput(err.Error())
				case len(devices) == 0:
					status.SetText("未检测到设备")
					setOutput("请连接设备并开启 USB 调试，然后点击刷新设备信息。")
				case result.selectedIndex < 0:
					status.SetText(fmt.Sprintf("检测到 %d 台设备，请选择后刷新", len(devices)))
				default:
					status.SetText("设备信息已更新")
					setOutput(result.info)
					if devices[result.selectedIndex].state == "device" {
						rootButton.SetEnabled(true)
					}
				}
			})
		}()
	}

	startRootFlow := func() {
		index := devicePicker.CurrentIndex()
		if index < 0 || index >= len(devices) {
			status.SetText("请先选择设备")
			setOutput("请先在下拉列表中选择一台已连接的设备。")
			return
		}
		selected := devices[index]

		refreshButton.SetEnabled(false)
		rootButton.SetEnabled(false)
		devicePicker.SetEnabled(false)
		status.SetText("正在执行提权流程…")
		setOutput("")

		go func() {
			ctx, cancel := context.WithTimeout(windowContext, 5*time.Minute)
			defer cancel()

			opts := rootFlowOptions{
				Device:            selected,
				RepoURL:           defaultRepoURL,
				RepoCommit:        defaultRepoCommit,
				NDKDir:            strings.TrimSpace(ndkEdit.Text()),
				CMakeExe:          strings.TrimSpace(cmakeEdit.Text()),
				NinjaExe:          strings.TrimSpace(ninjaEdit.Text()),
				ExpectedModel:     "DBY-W09",
				ExpectedVersion:   "4.2.0.213",
				ExpectedKernelSub: "4.19.157-perf+",
			}

			err := runRootEscalationFlow(ctx, opts, func(msg string) {
				closing.Lock()
				defer closing.Unlock()
				if windowContext.Err() != nil {
					return
				}
				window.Synchronize(func() {
					if windowContext.Err() != nil {
						return
					}
					status.SetText(msg)
					appendOutput(msg)
				})
			})

			closing.Lock()
			defer closing.Unlock()
			if windowContext.Err() != nil {
				return
			}
			window.Synchronize(func() {
				if windowContext.Err() != nil {
					return
				}
				refreshButton.SetEnabled(true)
				devicePicker.SetEnabled(len(devices) > 0)
				if selected.state == "device" {
					rootButton.SetEnabled(true)
				}
				if err != nil {
					status.SetText("提权流程失败")
					appendOutput("[错误] " + err.Error())
				} else {
					status.SetText("交互式 ADB shell 已启动")
				}
			})
		}()
	}
	defaultCMake, _ := resolveCMake("")
	defaultNinja, _ := resolveNinja("", "")
	defaultNDK := resolveNDKDir("")
	if defaultNDK == "" {
		defaultNDK = strings.TrimSpace(os.Getenv("ANDROID_NDK_ROOT"))
	}

	view := declarative.MainWindow{
		AssignTo: &window,
		Title:    title,
		Size:     declarative.Size{Width: 660, Height: 450},
		MinSize:  declarative.Size{Width: 500, Height: 370},
		Layout:   declarative.VBox{Margins: declarative.Margins{Left: 16, Top: 16, Right: 16, Bottom: 16}, Spacing: 10},
		Children: []declarative.Widget{
			declarative.Composite{
				Layout: declarative.HBox{MarginsZero: true, Spacing: 12},
				Children: []declarative.Widget{
					declarative.Label{Text: "ADB 设备"},
					declarative.ComboBox{
						AssignTo: &devicePicker,
						Enabled:  false,
					},
				},
			},
			declarative.Composite{
				Layout: declarative.HBox{MarginsZero: true, Spacing: 8},
				Children: []declarative.Widget{
					declarative.Label{Text: "NDK 路径"},
					declarative.LineEdit{AssignTo: &ndkEdit, Text: defaultNDK},
				},
			},
			declarative.Composite{
				Layout: declarative.HBox{MarginsZero: true, Spacing: 8},
				Children: []declarative.Widget{
					declarative.Label{Text: "CMake 路径"},
					declarative.LineEdit{AssignTo: &cmakeEdit, Text: defaultCMake},
				},
			},
			declarative.Composite{
				Layout: declarative.HBox{MarginsZero: true, Spacing: 8},
				Children: []declarative.Widget{
					declarative.Label{Text: "Ninja 路径"},
					declarative.LineEdit{AssignTo: &ninjaEdit, Text: defaultNinja},
				},
			},
			declarative.Composite{
				Layout: declarative.HBox{MarginsZero: true, Spacing: 12},
				Children: []declarative.Widget{
					declarative.PushButton{AssignTo: &refreshButton, Text: "刷新设备信息", OnClicked: refresh},
					declarative.PushButton{AssignTo: &rootButton, Text: "执行提权流程", Enabled: false, OnClicked: startRootFlow},
					declarative.Label{AssignTo: &status, Text: "请连接已授权 USB 调试的设备"},
					declarative.HSpacer{},
				},
			},
			declarative.TextEdit{AssignTo: &output, ReadOnly: true, VScroll: true},
		},
	}
	if err := view.Create(); err != nil {
		walk.MsgBox(nil, title, err.Error(), walk.MsgBoxIconError)
		os.Exit(1)
	}
	devicePicker.CurrentIndexChanged().Attach(func() {
		if refreshButton.Enabled() {
			status.SetText("请点击刷新设备信息")
			setOutput("")
		}
	})
	window.Closing().Attach(func(_ *bool, _ walk.CloseReason) {
		closing.Lock()
		defer closing.Unlock()
		cancelWindow()
	})
	refresh()
	window.Run()
}
