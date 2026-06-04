# 固件分析工作台

一个基于 `Python + pywebview` 的桌面工具，用来分析 `flash.bin`、固件镜像、ESP32 Dump 和常见 IoT 取证题。

## v1.0 功能

- 固件镜像基础信息分析
  - 文件大小
  - SHA-256
  - 非 `0xFF` 数据区域
- ESP32 分区表识别
- 命中线索提取
  - WiFi SSID / PSK
  - URL / MQTT Endpoint
  - 证书
  - SQLite
  - Core Dump 泄漏标记
  - 设备 ID / 序列号
- ASCII 字符串预览
- 十六进制 / ASCII 预览
- 固件文件清单
  - 可导出文件
  - 仅字符串引用文件
- 可疑文件自动识别与导出
  - JPEG
  - PEM 证书
  - SQLite
  - JSON Blob
  - Core Dump Leak

## 界面结构

- 顶部工具栏
- 左侧模块导航
- 右侧主工作区
- 底部状态栏

整体风格参考分析工作台布局，适合快速切换“总览、分区、命中线索、文件、十六进制”几个核心视角。

## 运行方式

```powershell
cd E:\pangushifinal\flash_webview_analyzer
python app.py
```

## 当前适合的题型

- `flash.bin` / `dump.bin`
- ESP32 / ESP8266 / MCU 原始 Flash 镜像
- 带 LittleFS / SPIFFS / SQLite / Config / Log 的 IoT 题目

## 当前限制

`v1.0` 里的“固件文件导出”主要基于已识别的字节片段和字符串引用，还不是完整的 LittleFS / SPIFFS 文件系统解析器。

也就是说：

- 能导出很多已经识别出的真实文件
- 还不能像完整文件浏览器那样 100% 还原目录树

## 后续计划

- LittleFS / SPIFFS 文件系统解析
- 固件内部目录树浏览
- 单文件内容预览
- JPEG / SQLite 更稳健恢复
- 熵热力图
- 自定义规则 / YARA 扫描
