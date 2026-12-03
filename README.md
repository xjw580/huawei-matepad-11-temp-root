# Android 设备信息

Windows 桌面工具，使用 Go 和 Walk。通过 USB 连接并授权 ADB 调试后，点击「刷新设备信息」即可查看序列号、设备型号、产品名称、HarmonyOS 版本、系统构建号和内核版本。

## 构建和运行

需要 Go 1.26 或更新版本，并将 Android Platform-Tools 加入 `PATH`。在项目根目录运行：

```powershell
go build -ldflags="-H windowsgui" -o .\build\deviceinfo.exe ./cmd/deviceinfo
.\build\deviceinfo.exe
```

也可以使用 `go run ./cmd/deviceinfo` 启动。界面一次读取一台 USB 设备。

## Windows 清单

`cmd/deviceinfo` 中的 `.syso` 文件内嵌了 Common Controls 6 和 DPI 设置。修改 `deviceinfo.manifest` 后，在该目录用 `rsrc` 重新生成对应架构的资源，例如：

```powershell
rsrc -arch amd64 -manifest deviceinfo.manifest -o rsrc_windows_amd64.syso
```
