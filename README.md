# RayNeo Log Tool 2.4.5

## Windows 便携版

把便携版完整解压到一个新文件夹，双击 `RayNeo_Log_Tool.exe`。账号组件和 Chromium 随包提供，保留同目录的 `_internal` 和 `browser`。

1. 打开日志，选择模型。首次点「登录」，在打开的浏览器里完成登录，再关闭这个窗口。Windows 优先使用已安装的 Edge 或 Chrome。
2. 点「分析」填写问题，也可点配对耗时、回连耗时、信号强度、上镜消息或蓝牙速率。工具提交相关片段、检索日志、继续分析并把结果显示在下方。
3. 在「问题定位」点行号查看原文。运行中可用「取消」，随后可立即重新分析。

「账号登录」使用所选网站当前账号的权限和用量。GPT 的「套餐授权」有单独的共享额度提示。其他模型的「API 接口」由用户配置，提交前会显示费用确认。

首次登录后的浏览器配置按模型保存在 `%LOCALAPPDATA%\RayNeoLogTool\browser_profiles`。账号过期或网页要求验证时，可以在所选模型的登录窗口完成后再运行。

大日志先读取有限样本，再按模型给出的关键词后台检索。分析报告标明实际覆盖范围，并验证引用的文件和行号。

## 源码运行

Windows 运行一次 `install.bat` 安装依赖，随后双击 `start.bat`。只在安装阶段下载组件。构建便携版运行 `python tools/build_windows.py`。

`python tools/run_ci_tests.py` 运行回归测试。设置 `RAYNEO_TEST_BROWSER=1` 可用 Chromium 测试模拟聊天页面，包括两轮提交、中文结果回填、取消卡住的等待和重新分析。打包后也会启动 EXE 执行同一流程。
