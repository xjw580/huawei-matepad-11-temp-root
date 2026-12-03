# Android 设备信息

Windows 桌面工具，使用 Go 和 Walk。连接设备并授权 ADB 调试后，点击「刷新设备信息」即可查看序列号、设备型号、产品名称、HarmonyOS 版本、系统构建号和内核版本。连接多台设备时，先在「ADB 设备」下拉框中选择目标，再点击刷新。

## 文件位置

Walk 界面、ADB 设备信息读取代码、Go 模块文件和 Windows 清单资源均位于项目根目录。

设备信息读取需要 `PATH` 中的 `adb`，由 Android Platform-Tools 提供。

## Windows 清单

根目录中的 `.syso` 文件内嵌了 Common Controls 6 和 DPI 设置。修改 `deviceinfo.manifest` 后，可在根目录用 `rsrc` 重新生成对应架构的资源。

```powershell
rsrc -arch amd64 -manifest deviceinfo.manifest -o rsrc_windows_amd64.syso
```
