# Phigros 4.0.5（商店版本 4.1.0.1）候选适配（v24）

日期：2026-12-12。输入是已解密的 arm64 IPA，商店显示版本 4.1.0.1，但应用 Info.plist 的 `CFBundleShortVersionString` 为 4.0.5、build 0。主程序及 UnityFramework 的 cryptid 均为 0。UnityFramework UUID 为 `b5aa815d-50bf-3359-a384-e62f3e39630f`。两个 Mach-O 及两个 Info.plist 的最低版本均为 iOS 15.0，构建 SDK 为 iOS 26.2（Xcode 26.3）。

工具按包内版本号 4.0.5 校验，配置名也是 4.0.5。

## 新版补丁位置

il2cpp 游戏代码有变化，原生引擎部分与 4.0.3 相同：崩溃回调、系统版本判断、CFString 和 selector 引用的地址都没有变，但每一处仍重新校验。

| 目标 | 4.0.3 地址 | 4.0.5 地址 |
| --- | --- | --- |
| Application.Quit(int) / Application.Quit() | 0x39237A0 / 0x39237F0 | 0x392384C / 0x392389C |
| 崩溃回调 | 0x8A1D48 | 0x8A1D48 |
| 系统版本判断入口 | 0x1443D08 | 0x1443D08 |
| bundle_id CFString / 原字符串 | 0x47E6FE8 / 0x43A3874 | 0x47E6FE8 / 0x43A3934 |
| bundleIdentifier stub / selector 引用 | 0x3C31620 / 0x480FDB8 | 0x3C316C0 / 0x480FDB8 |
| 兼容代码起始空隙 | 0x4490440 | 0x4490500 |

定位依据：

- 退出函数：在 `__text` 和 `il2cpp` 两节中搜索带 Quit 序言的函数，要求 +0x24 处的 adrp/add 指向 `UnityEngine.Application::Quit(System.Int32)`，结果唯一；无参数 Quit 位于其后 0x50，序言相同。
- 崩溃回调：0x8A1D48 符合完整的 28 字节回调序言，且注册者在 0x8A1CD8 取它的地址传入。
- 系统版本判断：在序言符合的候选中，只有两个各有 72 个 bl 调用者。反汇编确认 0x1443D08 把 (major, minor, subminor) 打包后调用 `__availability_version_check` 的 stub，即 `__isPlatformVersionAtLeast`；另一个候选 0xAAFD24 是无关的字符串处理函数。
- 登录补丁：CFString flags 0x7C8、长度 12，指向 `bundle_id=%@`；`__objc_stubs` 中只有 0x3C316C0 处的 stub 用 adrp/ldr x1 读取 `bundleIdentifier` 的 selref，并以 `br x16` 结尾。
- 空隙：`__TEXT` 最后一节 `__eh_frame` 结束后的第一个 16 字节对齐地址。

## ZIP64 输入

这份 IPA 由 Info-ZIP 生成，体积 2,329,196,921 字节。2,920 个条目中有 206 个的本地头偏移超过 2 GiB（0x80000000），中央目录把这些偏移写成 0xFFFFFFFF，真实值放在 ZIP64 扩展字段里；文件结尾带有 ZIP64 结尾记录和定位器。所有数值实际都在 32 位范围内，旧打包器却会遇到 ZIP64 定位器就停止。

`patch_ipa.py` 现在可以读取单卷 ZIP64：

- 中央目录的位置和条目数取自 ZIP64 结尾记录，并校验记录长度及它与定位器的相对位置。
- 值为 0xFFFFFFFF 的大小或偏移，从 ZIP64 扩展字段中按规范顺序解析出来。
- 原样复制的条目会把新偏移写回 ZIP64 扩展字段；没有该字段的条目若偏移超过 4 GiB，就直接拒绝。
- 被替换的条目去掉旧的 ZIP64 扩展字段，因为新的本地头直接写入真实的 32 位大小。
- 源文件是 ZIP64 时，输出同样写入 ZIP64 结尾记录和定位器。

`zipcheck.py` 原本也会解析 ZIP64 扩展字段，但检查时没有用到解析结果，把 0xFFFFFFFF 当成了真实偏移，现在已经修正。

## 离线结果

- 完整转换生成候选 IPA，输出 2,327,705,433 字节；ZIP 条目由 2,920 个变为 2,918 个，去掉了两个旧的 `CodeResources`。
- 两个 Quit、崩溃回调、bundle_id 字面量、bundleIdentifier 钩子和系统版本判断的补丁，都打在上表所列的地址。
- 转换后的两个 Mach-O 都通过 iOS 12 classic dyld 与 iOS 13/14 加载规则检查，且不再保留 chained fixups。
- `zipcheck.py`：输入和输出都是 0 个本地头问题、0 个警告；`zipfile.testzip()`：所有条目的 CRC 都正确；`ipa_sanity.py`：没有残留的签名材料，两个 Mach-O 都保持 0755 权限。
- 导入符号：UnityFramework 共 1,876 个导入，没有一个来自 iOS 12 上不存在的库；`report/weak.txt` 的 407 个弱链接名称在本构建中全部仍被引用，没有发现新的依赖。
- 40 项回归测试通过（1 项按环境跳过，与以前相同），其中包括新增的 ZIP64 解析、重打包和 zipcheck 测试。
- 以上结果不代表真机已经验证。启动、账号、云功能、音频和触摸都要在重新签名后的设备上测试。iOS 12.0/12.1 的 Swift 运行库兼容性仍不保证。

## 便携版

GUI 会检查输出 IPA 的版本是否在 `SUPPORTED_VERSIONS` 中，而这个表编译在 exe 里，所以要支持 4.0.5，必须用 `src/build_portable.py` 重新构建便携版。
