# WfpBlocker

基于 Windows Filtering Platform (WFP) 的轻量级进程与 IP/CIDR 阻断动态链接库（`WfpBlocker.dll`），使用 C++ 编写，导出标准 C 接口（`__stdcall`），便于 C# 等语言通过 P/Invoke 调用。

## 下载预编译 DLL

无需配置本地 C++ 编译环境，可直接前往 [Releases 页面](https://github.com/Super-Gravity-collab/WfpBlocker/releases/latest) 下载最新版本的压缩包（无需登录 GitHub）：

- `WfpBlocker-win-x64.zip`：适用于 64 位（x64）Windows 应用
- `WfpBlocker-win-x86.zip`：适用于 32 位（x86）Windows 应用

> 压缩包内为静态链接 MSVC 运行时（`/MT`）编译的 `WfpBlocker.dll`，仅依赖系统自带的 `fwpuclnt.dll` 与 `KERNEL32.dll`，无需额外安装 VC++ Redistributable。

## 导出函数

| 函数名 | 说明 |
| --- | --- |
| `WfpBlockExe(const wchar_t* exePath)` | 禁用指定 `.exe` 联网（自动放行 Loopback） |
| `WfpBlockExeBatch(const wchar_t* const* exePaths, int count)` | 单次事务批量禁用多个 `.exe` 联网 |
| `WfpUnblockExe(const wchar_t* exePath)` | 解除指定 `.exe` 的联网限制 |
| `WfpUnblockExeBatch(const wchar_t* const* exePaths, int count)` | 单次事务批量解除多个 `.exe` 的联网限制 |
| `WfpIsExeBlocked(const wchar_t* exePath, int* isBlocked)` | 查询指定 `.exe` 是否已被禁用（O(1) 确定性 Key 精确查询） |
| `WfpBlockIpv4CidrBatch(const wchar_t* groupName, const WfpIpv4Cidr* items, int count)` | 按分组批量阻断 IPv4 / CIDR |
| `WfpBlockIpv6CidrBatch(const wchar_t* groupName, const WfpIpv6Cidr* items, int count)` | 按分组批量阻断 IPv6 / CIDR |
| `WfpClearGroupRules(const wchar_t* groupName)` | 按分组名清理规则 |
| `WfpClearAllRules()` | 移除本工具创建的全部规则（含 SubLayer 与 Provider） |

> 注：操作 WFP 规则通常需要**管理员权限**。所有函数返回 Win32 `DWORD` 状态码（`0` 表示 `ERROR_SUCCESS`）。建议统一传入标准完整路径（例如 `Path.GetFullPath` / `Directory.GetFiles` 返回的路径），避免文件删除后因 8.3 短路径无法展开而匹配失败。

## GitHub Actions 自动编译

每次推送到 `main` / `master` 或手动触发 workflow 时，GitHub Actions 会自动在 `windows-latest` 上编译出 **x64** 和 **x86** 两个架构的 `WfpBlocker.dll`（静态链接 MSVC 运行时 `/MT`，无需额外安装 VC++ Redistributable）：

- 在仓库的 **Actions** 页面选择最新的工作流运行记录，即可在 **Artifacts** 区域下载 `WfpBlocker-win-x64` 或 `WfpBlocker-win-x86`。
- 推送 `v*` 格式的标签（如 `git tag v1.0.0 && git push origin v1.0.0`）时，还会自动创建 GitHub Release 并附带构建好的压缩包。

## C# P/Invoke 调用示例

```csharp
using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct WfpIpv4Cidr
{
    public uint AddrHostOrder; // 主机字节序
    public byte PrefixLength;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
public unsafe struct WfpIpv6Cidr
{
    public fixed byte Addr[16]; // 网络字节序
    public byte PrefixLength;
}

public static class WfpBlockerNative
{
    private const string DllName = "WfpBlocker.dll";

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    public static extern uint WfpBlockExe(string exePath);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    public static extern uint WfpBlockExeBatch(
        [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] exePaths,
        int count);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    public static extern uint WfpUnblockExe(string exePath);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    public static extern uint WfpUnblockExeBatch(
        [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] exePaths,
        int count);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    public static extern uint WfpIsExeBlocked(string exePath, out int isBlocked);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    public static extern uint WfpBlockIpv4CidrBatch(string groupName, WfpIpv4Cidr[] items, int count);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    public static extern uint WfpBlockIpv6CidrBatch(string groupName, WfpIpv6Cidr[] items, int count);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    public static extern uint WfpClearGroupRules(string groupName);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall)]
    public static extern uint WfpClearAllRules();
}
```
