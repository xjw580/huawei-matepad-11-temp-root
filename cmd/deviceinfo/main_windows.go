package main

import (
	"context"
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
	var refreshButton *walk.PushButton
	var status *walk.Label
	var output *walk.TextEdit

	windowContext, cancelWindow := context.WithCancel(context.Background())
	defer cancelWindow()
	var closing sync.Mutex

	refresh := func() {
		refreshButton.SetEnabled(false)
		status.SetText("正在读取设备信息…")
		output.SetText("")

		go func() {
			ctx, cancel := context.WithTimeout(windowContext, 15*time.Second)
			defer cancel()
			info, err := readDeviceInfo(ctx)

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
				if err != nil {
					status.SetText("读取失败")
					message := strings.ReplaceAll(err.Error(), "\r\n", "\n")
					output.SetText(strings.ReplaceAll(message, "\n", "\r\n"))
					return
				}
				status.SetText("设备信息已更新")
				output.SetText(info)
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
	window.Closing().Attach(func(_ *bool, _ walk.CloseReason) {
		closing.Lock()
		defer closing.Unlock()
		cancelWindow()
	})
	window.Run()
}
