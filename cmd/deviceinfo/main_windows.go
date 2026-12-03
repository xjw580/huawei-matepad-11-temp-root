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
	const title = "Android 设备信息"

	var window *walk.MainWindow
	var devicePicker *walk.ComboBox
	var refreshButton *walk.PushButton
	var status *walk.Label
	var output *walk.TextEdit

	windowContext, cancelWindow := context.WithCancel(context.Background())
	defer cancelWindow()
	var closing sync.Mutex
	var devices []adbDevice

	refresh := func() {
		var previous adbDevice
		if index := devicePicker.CurrentIndex(); index >= 0 && index < len(devices) {
			previous = devices[index]
		}
		refreshButton.SetEnabled(false)
		devicePicker.SetEnabled(false)
		status.SetText("正在读取设备信息…")
		output.SetText("")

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
					message := strings.ReplaceAll(err.Error(), "\r\n", "\n")
					output.SetText(strings.ReplaceAll(message, "\n", "\r\n"))
				case len(devices) == 0:
					status.SetText("未检测到设备")
					output.SetText("请连接设备并开启 USB 调试，然后点击刷新设备信息。")
				case result.selectedIndex < 0:
					status.SetText(fmt.Sprintf("检测到 %d 台设备，请选择后刷新", len(devices)))
				default:
					status.SetText("设备信息已更新")
					output.SetText(result.info)
				}
			})
		}()
	}

	view := declarative.MainWindow{
		AssignTo: &window,
		Title:    title,
		Size:     declarative.Size{Width: 560, Height: 320},
		MinSize:  declarative.Size{Width: 400, Height: 260},
		Layout:   declarative.VBox{Margins: declarative.Margins{Left: 16, Top: 16, Right: 16, Bottom: 16}, Spacing: 12},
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
				Layout: declarative.HBox{MarginsZero: true, Spacing: 12},
				Children: []declarative.Widget{
					declarative.PushButton{AssignTo: &refreshButton, Text: "刷新设备信息", OnClicked: refresh},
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
			output.SetText("")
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
