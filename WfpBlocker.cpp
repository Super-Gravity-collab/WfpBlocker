#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>
#include <fwpmu.h>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <new>

#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "uuid.lib")

// 自定义专属 GUID
// {9A3E5D11-4F2B-4C8A-8E11-7C9B2A4D6F01}
static const GUID PROVIDER_GUID =
    { 0x9a3e5d11, 0x4f2b, 0x4c8a, { 0x8e, 0x11, 0x7c, 0x9b, 0x2a, 0x4d, 0x6f, 0x01 } };

// {9A3E5D11-4F2B-4C8A-8E11-7C9B2A4D6F02}
static const GUID SUBLAYER_GUID =
    { 0x9a3e5d11, 0x4f2b, 0x4c8a, { 0x8e, 0x11, 0x7c, 0x9b, 0x2a, 0x4d, 0x6f, 0x02 } };

// 4 条 Loopback 放行规则的固定 filterKey（用于幂等补建）
static const GUID LOOPBACK_FILTER_GUIDS[4] = {
    { 0x9a3e5d11, 0x4f2b, 0x4c8a, { 0x8e, 0x11, 0x7c, 0x9b, 0x2a, 0x4d, 0x6f, 0x11 } },
    { 0x9a3e5d11, 0x4f2b, 0x4c8a, { 0x8e, 0x11, 0x7c, 0x9b, 0x2a, 0x4d, 0x6f, 0x12 } },
    { 0x9a3e5d11, 0x4f2b, 0x4c8a, { 0x8e, 0x11, 0x7c, 0x9b, 0x2a, 0x4d, 0x6f, 0x13 } },
    { 0x9a3e5d11, 0x4f2b, 0x4c8a, { 0x8e, 0x11, 0x7c, 0x9b, 0x2a, 0x4d, 0x6f, 0x14 } }
};

static const GUID BLOCK_LAYERS_ALL[4] = {
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
};

static const GUID BLOCK_LAYERS_V4[2] = {
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
};

static const GUID BLOCK_LAYERS_V6[2] = {
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
};

static const wchar_t* INTERNAL_EXE_NAME = L"NetBlocker_Exe";
static const wchar_t* INTERNAL_LOOPBACK_NAME = L"NetBlocker_Loopback";
static const wchar_t* INTERNAL_GROUP_PREFIX = L"NetBlocker_Group_";

// FWP_UINT8 权重合法范围 0~15：Loopback 放行(15) > 阻断规则(10)
static const UINT8 WEIGHT_LOOPBACK_PERMIT = 15;
static const UINT8 WEIGHT_BLOCK = 10;

// 路径允许最大字符数（Windows 扩展路径上限 32767）
static const size_t MAX_EXTENDED_PATH_CHARS = 32767;

#pragma pack(push, 1)
struct WfpIpv4Cidr {
    UINT32 addrHostOrder; // 注意：WFP FWP_V4_ADDR_AND_MASK 要求主机字节序
    UINT8 prefixLength;
};

struct WfpIpv6Cidr {
    UINT8 addr[16];       // 注意：WFP FWP_V6_ADDR_AND_MASK 要求网络字节序
    UINT8 prefixLength;
};
#pragma pack(pop)

// 轻量级动态数组，避免引入 STL 异常依赖
struct FilterIdList {
    UINT64* data = nullptr;
    size_t count = 0;
    size_t capacity = 0;

    bool Push(UINT64 id) {
        if (count >= capacity) {
            size_t newCap = (capacity == 0) ? 32 : capacity * 2;
            UINT64* newData = static_cast<UINT64*>(std::realloc(data, newCap * sizeof(UINT64)));
            if (!newData) return false;
            data = newData;
            capacity = newCap;
        }
        data[count++] = id;
        return true;
    }

    ~FilterIdList() {
        std::free(data);
    }
};

// 轻量级 RAII 宽字符缓冲区（用于任意长度路径规范化）
struct WideBuffer {
    wchar_t* data = nullptr;
    size_t length = 0; // 不含结尾 '\0'

    bool Allocate(size_t capacityWithNull) {
        std::free(data);
        data = static_cast<wchar_t*>(std::malloc(capacityWithNull * sizeof(wchar_t)));
        if (!data) {
            length = 0;
            return false;
        }
        data[0] = L'\0';
        length = 0;
        return true;
    }

    void Swap(WideBuffer& other) {
        wchar_t* tmpData = data;
        size_t tmpLen = length;
        data = other.data;
        length = other.length;
        other.data = tmpData;
        other.length = tmpLen;
    }

    ~WideBuffer() {
        std::free(data);
    }
};

struct ExeBlockEntry {
    WideBuffer normPath;
    GUID filterKeys[4] = {};
    FWP_BYTE_BLOB* appId = nullptr;

    ~ExeBlockEntry() {
        if (appId) {
            FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
        }
    }
};

struct ExeBlockEntryArray {
    ExeBlockEntry* items = nullptr;
    int count = 0;

    bool Allocate(int n) {
        if (n <= 0) return true;
        items = new (std::nothrow) ExeBlockEntry[static_cast<size_t>(n)]();
        if (!items) return false;
        count = n;
        return true;
    }

    ~ExeBlockEntryArray() {
        delete[] items;
    }
};

enum class LayerScope { All, V4Only, V6Only };

static bool IsLayerInScope(const GUID& layer, LayerScope scope) {
    if (scope == LayerScope::All) return true;
    if (scope == LayerScope::V4Only) {
        return layer == FWPM_LAYER_ALE_AUTH_CONNECT_V4 || layer == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    }
    return layer == FWPM_LAYER_ALE_AUTH_CONNECT_V6 || layer == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
}

// 事务开启带退避重试（总计约 2 秒）
static DWORD BeginTransactionWithRetry(HANDLE engine) {
    static const DWORD kBackoffMs[] = { 50, 50, 100, 100, 100, 150, 150, 150, 200, 200, 200, 200, 200, 200 };
    static const int kMaxRetries = static_cast<int>(sizeof(kBackoffMs) / sizeof(kBackoffMs[0]));

    DWORD status = FwpmTransactionBegin0(engine, 0);
    for (int i = 0; i < kMaxRetries && status == FWP_E_TXN_IN_PROGRESS; ++i) {
        Sleep(kBackoffMs[i]);
        status = FwpmTransactionBegin0(engine, 0);
    }
    return status;
}

// 静态分配/动态扩容路径规范化（相对路径 -> 完整路径 -> 长路径），禁止静默截断
static DWORD NormalizePathDynamic(const wchar_t* input, WideBuffer& outNorm) {
    if (!input || !*input) return ERROR_INVALID_PARAMETER;

    size_t rawLen = std::wcslen(input);
    if (rawLen > MAX_EXTENDED_PATH_CHARS) return ERROR_FILENAME_EXCED_RANGE;

    DWORD fullReq = GetFullPathNameW(input, 0, nullptr, nullptr);
    if (fullReq == 0) {
        DWORD err = GetLastError();
        return (err != ERROR_SUCCESS) ? err : ERROR_INVALID_NAME;
    }
    if (fullReq > MAX_EXTENDED_PATH_CHARS + 1) return ERROR_FILENAME_EXCED_RANGE;

    WideBuffer fullBuf;
    if (!fullBuf.Allocate(fullReq)) return ERROR_OUTOFMEMORY;

    DWORD fullWritten = GetFullPathNameW(input, fullReq, fullBuf.data, nullptr);
    if (fullWritten == 0 || fullWritten >= fullReq) {
        DWORD err = GetLastError();
        return (err != ERROR_SUCCESS) ? err : ERROR_FILENAME_EXCED_RANGE;
    }
    fullBuf.length = fullWritten;

    DWORD longReq = GetLongPathNameW(fullBuf.data, nullptr, 0);
    if (longReq > 0 && longReq <= MAX_EXTENDED_PATH_CHARS + 1) {
        WideBuffer longBuf;
        if (!longBuf.Allocate(longReq)) return ERROR_OUTOFMEMORY;
        DWORD longWritten = GetLongPathNameW(fullBuf.data, longBuf.data, longReq);
        if (longWritten > 0 && longWritten < longReq) {
            longBuf.length = longWritten;
            outNorm.Swap(longBuf);
            return ERROR_SUCCESS;
        }
    }

    // 文件不存在等情况导致 GetLongPathNameW 失败时，完整保留 GetFullPathNameW 结果
    outNorm.Swap(fullBuf);
    return ERROR_SUCCESS;
}

// 区域无关转小写（确保路径大小写归一化与 NTFS 一致）
static DWORD LowercaseInvariant(const WideBuffer& src, WideBuffer& outLower) {
    int srcCharsWithNull = static_cast<int>(src.length + 1);
    int req = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, src.data, srcCharsWithNull, nullptr, 0, nullptr, nullptr, 0);
    if (req <= 0) {
        DWORD err = GetLastError();
        return (err != ERROR_SUCCESS) ? err : ERROR_INVALID_PARAMETER;
    }

    if (!outLower.Allocate(static_cast<size_t>(req))) return ERROR_OUTOFMEMORY;
    int written = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, src.data, srcCharsWithNull, outLower.data, req, nullptr, nullptr, 0);
    if (written <= 0) {
        DWORD err = GetLastError();
        return (err != ERROR_SUCCESS) ? err : ERROR_INVALID_PARAMETER;
    }

    outLower.length = static_cast<size_t>(written - 1);
    return ERROR_SUCCESS;
}

// 自包含 FIPS 180-4 SHA-256（无额外系统 DLL 依赖）
struct Sha256 {
    UINT32 state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    UINT64 bitCount = 0;
    UINT8 buffer[64] = {};
    size_t bufferLen = 0;

    static UINT32 RotR(UINT32 x, int n) {
        return (x >> n) | (x << (32 - n));
    }

    void Transform(const UINT8 block[64]) {
        static const UINT32 k[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };

        UINT32 w[64] = {};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<UINT32>(block[i * 4]) << 24) |
                   (static_cast<UINT32>(block[i * 4 + 1]) << 16) |
                   (static_cast<UINT32>(block[i * 4 + 2]) << 8) |
                   static_cast<UINT32>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            UINT32 s0 = RotR(w[i - 15], 7) ^ RotR(w[i - 15], 18) ^ (w[i - 15] >> 3);
            UINT32 s1 = RotR(w[i - 2], 17) ^ RotR(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        UINT32 a = state[0], b = state[1], c = state[2], d = state[3];
        UINT32 e = state[4], f = state[5], g = state[6], h = state[7];

        for (int i = 0; i < 64; ++i) {
            UINT32 S1 = RotR(e, 6) ^ RotR(e, 11) ^ RotR(e, 25);
            UINT32 ch = (e & f) ^ ((~e) & g);
            UINT32 temp1 = h + S1 + ch + k[i] + w[i];
            UINT32 S0 = RotR(a, 2) ^ RotR(a, 13) ^ RotR(a, 22);
            UINT32 maj = (a & b) ^ (a & c) ^ (b & c);
            UINT32 temp2 = S0 + maj;

            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }

        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    void Update(const void* data, size_t len) {
        const UINT8* bytes = static_cast<const UINT8*>(data);
        bitCount += static_cast<UINT64>(len) * 8ULL;

        while (len > 0) {
            size_t copyLen = 64 - bufferLen;
            if (copyLen > len) copyLen = len;
            std::memcpy(buffer + bufferLen, bytes, copyLen);
            bufferLen += copyLen;
            bytes += copyLen;
            len -= copyLen;

            if (bufferLen == 64) {
                Transform(buffer);
                bufferLen = 0;
            }
        }
    }

    void Final(UINT8 digest[32]) {
        buffer[bufferLen++] = 0x80;
        if (bufferLen > 56) {
            while (bufferLen < 64) buffer[bufferLen++] = 0;
            Transform(buffer);
            bufferLen = 0;
        }
        while (bufferLen < 56) buffer[bufferLen++] = 0;

        for (int i = 0; i < 8; ++i) {
            buffer[56 + i] = static_cast<UINT8>((bitCount >> ((7 - i) * 8)) & 0xFFu);
        }
        Transform(buffer);

        for (int i = 0; i < 8; ++i) {
            digest[i * 4]     = static_cast<UINT8>((state[i] >> 24) & 0xFFu);
            digest[i * 4 + 1] = static_cast<UINT8>((state[i] >> 16) & 0xFFu);
            digest[i * 4 + 2] = static_cast<UINT8>((state[i] >> 8) & 0xFFu);
            digest[i * 4 + 3] = static_cast<UINT8>(state[i] & 0xFFu);
        }
    }
};

// 根据规范化小写路径与层索引生成确定性 128-bit filterKey（支持 O(1) 查询与删除）
static void ComputeExeFilterKeys(const WideBuffer& lowerNormPath, GUID outKeys[4]) {
    static const char kDomain[] = "NetBlocker_Exe_v1:";
    for (int i = 0; i < 4; ++i) {
        Sha256 sha;
        sha.Update(kDomain, sizeof(kDomain) - 1);
        UINT8 layerByte = static_cast<UINT8>('0' + i);
        sha.Update(&layerByte, 1);
        UINT8 colon = ':';
        sha.Update(&colon, 1);
        sha.Update(lowerNormPath.data, lowerNormPath.length * sizeof(wchar_t));

        UINT8 digest[32] = {};
        sha.Final(digest);

        std::memcpy(&outKeys[i], digest, 16);
        // 标记为 RFC 4122 命名哈希 UUID (version 5 / variant 1)
        outKeys[i].Data3 = static_cast<unsigned short>((outKeys[i].Data3 & 0x0FFFu) | 0x5000u);
        outKeys[i].Data4[0] = static_cast<unsigned char>((outKeys[i].Data4[0] & 0x3Fu) | 0x80u);
    }
}

static DWORD PrepareExeKeys(const wchar_t* exePath, WideBuffer& outNormPath, GUID outKeys[4]) {
    DWORD status = NormalizePathDynamic(exePath, outNormPath);
    if (status != ERROR_SUCCESS) return status;

    WideBuffer lowerPath;
    status = LowercaseInvariant(outNormPath, lowerPath);
    if (status != ERROR_SUCCESS) return status;

    ComputeExeFilterKeys(lowerPath, outKeys);
    return ERROR_SUCCESS;
}

// 构造带隔离前缀的内部组名（拒绝静默截断，避免组名冲突）
static bool BuildInternalGroupName(const wchar_t* groupName, wchar_t* outBuf, size_t outLen) {
    if (!groupName || !*groupName) return false;
    size_t prefixLen = std::wcslen(INTERNAL_GROUP_PREFIX);
    size_t groupLen = std::wcslen(groupName);
    if (prefixLen + groupLen >= outLen) return false;
    int written = swprintf_s(outBuf, outLen, L"%s%s", INTERNAL_GROUP_PREFIX, groupName);
    return written > 0;
}

// IPv6 主机位清零
static void ZeroIpv6HostBits(UINT8 addr[16], UINT8 prefixLength) {
    if (prefixLength >= 128) return;
    int fullBytes = prefixLength / 8;
    int remBits = prefixLength % 8;
    if (remBits > 0) {
        addr[fullBytes] &= static_cast<UINT8>(0xFFu << (8 - remBits));
        fullBytes++;
    }
    for (int i = fullBytes; i < 16; ++i) {
        addr[i] = 0;
    }
}

// 检查专属 Provider 是否已注册
static DWORD CheckProviderExists(HANDLE engine, bool* exists) {
    *exists = false;
    FWPM_PROVIDER0* existingProvider = nullptr;
    DWORD status = FwpmProviderGetByKey0(engine, &PROVIDER_GUID, &existingProvider);
    if (status == ERROR_SUCCESS) {
        FwpmFreeMemory0(reinterpret_cast<void**>(&existingProvider));
        *exists = true;
        return ERROR_SUCCESS;
    }
    if (status == FWP_E_PROVIDER_NOT_FOUND) {
        return ERROR_SUCCESS;
    }
    return status;
}

// 打开引擎并幂等确保 Provider、SubLayer 及 4 条 Loopback 放行规则均存在
static DWORD OpenEngineAndEnsureSubLayer(HANDLE* engine) {
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, engine);
    if (status != ERROR_SUCCESS) return status;

    bool providerExists = false;
    status = CheckProviderExists(*engine, &providerExists);
    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(*engine);
        *engine = nullptr;
        return status;
    }

    bool needProvider = !providerExists;
    bool needSubLayer = false;
    bool needLoopback[4] = {};
    bool anyLoopbackMissing = false;

    FWPM_SUBLAYER0* existingSubLayer = nullptr;
    status = FwpmSubLayerGetByKey0(*engine, &SUBLAYER_GUID, &existingSubLayer);
    if (status == FWP_E_SUBLAYER_NOT_FOUND) {
        needSubLayer = true;
    } else if (status == ERROR_SUCCESS) {
        FwpmFreeMemory0(reinterpret_cast<void**>(&existingSubLayer));
    } else {
        FwpmEngineClose0(*engine);
        *engine = nullptr;
        return status;
    }

    for (int i = 0; i < 4; ++i) {
        FWPM_FILTER0* existingFilter = nullptr;
        status = FwpmFilterGetByKey0(*engine, &LOOPBACK_FILTER_GUIDS[i], &existingFilter);
        if (status == FWP_E_FILTER_NOT_FOUND) {
            needLoopback[i] = true;
            anyLoopbackMissing = true;
        } else if (status == ERROR_SUCCESS) {
            FwpmFreeMemory0(reinterpret_cast<void**>(&existingFilter));
        } else {
            FwpmEngineClose0(*engine);
            *engine = nullptr;
            return status;
        }
    }

    if (!needProvider && !needSubLayer && !anyLoopbackMissing) {
        return ERROR_SUCCESS;
    }

    status = BeginTransactionWithRetry(*engine);
    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(*engine);
        *engine = nullptr;
        return status;
    }

    if (needProvider) {
        FWPM_PROVIDER0 provider = {};
        provider.providerKey = PROVIDER_GUID;
        provider.displayData.name = const_cast<wchar_t*>(L"NetBlocker Provider");
        provider.displayData.description = const_cast<wchar_t*>(L"Custom WFP App & IP Blocker");
        provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        status = FwpmProviderAdd0(*engine, &provider, nullptr);
        if (status == FWP_E_ALREADY_EXISTS) status = ERROR_SUCCESS;
    }

    if (status == ERROR_SUCCESS && needSubLayer) {
        FWPM_SUBLAYER0 subLayer = {};
        subLayer.subLayerKey = SUBLAYER_GUID;
        subLayer.providerKey = const_cast<GUID*>(&PROVIDER_GUID);
        subLayer.displayData.name = const_cast<wchar_t*>(L"NetBlocker SubLayer");
        subLayer.displayData.description = const_cast<wchar_t*>(L"SubLayer for blocked apps and IPs");
        subLayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        subLayer.weight = 0xFFFF;
        status = FwpmSubLayerAdd0(*engine, &subLayer, nullptr);
        if (status == FWP_E_ALREADY_EXISTS) status = ERROR_SUCCESS;
    }

    if (status == ERROR_SUCCESS && anyLoopbackMissing) {
        FWPM_FILTER_CONDITION0 cond = {};
        cond.fieldKey = FWPM_CONDITION_FLAGS;
        cond.matchType = FWP_MATCH_FLAGS_ALL_SET;
        cond.conditionValue.type = FWP_UINT32;
        cond.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

        for (int i = 0; i < 4; ++i) {
            if (!needLoopback[i]) continue;
            FWPM_FILTER0 filter = {};
            filter.filterKey = LOOPBACK_FILTER_GUIDS[i];
            filter.layerKey = BLOCK_LAYERS_ALL[i];
            filter.subLayerKey = SUBLAYER_GUID;
            filter.providerKey = const_cast<GUID*>(&PROVIDER_GUID);
            filter.displayData.name = const_cast<wchar_t*>(INTERNAL_LOOPBACK_NAME);
            filter.displayData.description = const_cast<wchar_t*>(L"Permit local loopback traffic");
            filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
            filter.action.type = FWP_ACTION_PERMIT;
            filter.weight.type = FWP_UINT8;
            filter.weight.uint8 = WEIGHT_LOOPBACK_PERMIT;
            filter.numFilterConditions = 1;
            filter.filterCondition = &cond;

            status = FwpmFilterAdd0(*engine, &filter, nullptr, nullptr);
            if (status == FWP_E_ALREADY_EXISTS) status = ERROR_SUCCESS;
            if (status != ERROR_SUCCESS) break;
        }
    }

    if (status == ERROR_SUCCESS) {
        status = FwpmTransactionCommit0(*engine);
    } else {
        FwpmTransactionAbort0(*engine);
    }

    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(*engine);
        *engine = nullptr;
    }
    return status;
}

// 两阶段枚举与删除：先收集全部匹配 filterId，销毁枚举句柄后再统一删除
static DWORD DeleteProviderFilters(
    HANDLE engine,
    const wchar_t* internalGroupName,
    LayerScope scope,
    bool onlyBlockAction)
{
    // 若专属 Provider 尚未注册，直接返回成功，避免 FwpmFilterCreateEnumHandle0 报 FWP_E_PROVIDER_NOT_FOUND
    bool providerExists = false;
    DWORD status = CheckProviderExists(engine, &providerExists);
    if (status != ERROR_SUCCESS || !providerExists) return status;

    FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate = {};
    enumTemplate.providerKey = const_cast<GUID*>(&PROVIDER_GUID);
    enumTemplate.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
    enumTemplate.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME;
    enumTemplate.actionMask = 0xFFFFFFFF;

    HANDLE enumHandle = nullptr;
    status = FwpmFilterCreateEnumHandle0(engine, &enumTemplate, &enumHandle);
    if (status != ERROR_SUCCESS) return status;

    FilterIdList idsToDelete;
    const bool matchAll = (internalGroupName == nullptr);

    while (true) {
        FWPM_FILTER0** filters = nullptr;
        UINT32 numReturned = 0;
        status = FwpmFilterEnum0(engine, enumHandle, 100, &filters, &numReturned);
        if (status != ERROR_SUCCESS || numReturned == 0) {
            if (filters) FwpmFreeMemory0(reinterpret_cast<void**>(&filters));
            break;
        }

        for (UINT32 i = 0; i < numReturned; ++i) {
            FWPM_FILTER0* f = filters[i];
            if (!f || f->subLayerKey != SUBLAYER_GUID) continue;
            if (!IsLayerInScope(f->layerKey, scope)) continue;
            if (onlyBlockAction && f->action.type != FWP_ACTION_BLOCK) continue;

            bool matched = matchAll ||
                (f->displayData.name && std::wcscmp(f->displayData.name, internalGroupName) == 0);

            if (matched && !idsToDelete.Push(f->filterId)) {
                status = ERROR_OUTOFMEMORY;
                break;
            }
        }

        if (filters) FwpmFreeMemory0(reinterpret_cast<void**>(&filters));
        if (status != ERROR_SUCCESS) break;
    }

    FwpmFilterDestroyEnumHandle0(engine, enumHandle);
    if (status != ERROR_SUCCESS) return status;

    for (size_t i = 0; i < idsToDelete.count; ++i) {
        DWORD delStatus = FwpmFilterDeleteById0(engine, idsToDelete.data[i]);
        if (delStatus != ERROR_SUCCESS && delStatus != FWP_E_FILTER_NOT_FOUND) {
            return delStatus;
        }
    }

    return ERROR_SUCCESS;
}

static DWORD DeleteFilterKeysInCurrentTxn(HANDLE engine, const GUID keys[4]) {
    for (int i = 0; i < 4; ++i) {
        DWORD status = FwpmFilterDeleteByKey0(engine, &keys[i]);
        if (status != ERROR_SUCCESS && status != FWP_E_FILTER_NOT_FOUND) {
            return status;
        }
    }
    return ERROR_SUCCESS;
}

union CidrMaskStorage {
    FWP_V4_ADDR_AND_MASK v4;
    FWP_V6_ADDR_AND_MASK v6;
};

template <typename BuildConditionFn>
static DWORD ExecuteCidrBatch(
    const wchar_t* groupName,
    int count,
    LayerScope scope,
    const GUID (&layers)[2],
    const wchar_t* description,
    BuildConditionFn buildCondition)
{
    wchar_t internalGroup[256] = {};
    if (!BuildInternalGroupName(groupName, internalGroup, 256) || count < 0) {
        return ERROR_INVALID_PARAMETER;
    }

    HANDLE engine = nullptr;
    DWORD status = (count == 0)
        ? FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine)
        : OpenEngineAndEnsureSubLayer(&engine);
    if (status != ERROR_SUCCESS) return status;

    status = BeginTransactionWithRetry(engine);
    if (status == ERROR_SUCCESS) {
        status = DeleteProviderFilters(engine, internalGroup, scope, true);

        for (int i = 0; status == ERROR_SUCCESS && i < count; ++i) {
            CidrMaskStorage storage = {};
            FWPM_FILTER_CONDITION0 cond = {};
            buildCondition(i, cond, storage);

            for (const auto& layer : layers) {
                FWPM_FILTER0 filter = {};
                filter.layerKey = layer;
                filter.subLayerKey = SUBLAYER_GUID;
                filter.providerKey = const_cast<GUID*>(&PROVIDER_GUID);
                filter.displayData.name = internalGroup;
                filter.displayData.description = const_cast<wchar_t*>(description);
                filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
                filter.action.type = FWP_ACTION_BLOCK;
                filter.weight.type = FWP_UINT8;
                filter.weight.uint8 = WEIGHT_BLOCK;
                filter.numFilterConditions = 1;
                filter.filterCondition = &cond;

                status = FwpmFilterAdd0(engine, &filter, nullptr, nullptr);
                if (status != ERROR_SUCCESS) break;
            }
        }

        if (status == ERROR_SUCCESS) status = FwpmTransactionCommit0(engine);
        else FwpmTransactionAbort0(engine);
    }

    FwpmEngineClose0(engine);
    return status;
}

extern "C" {

// 1. 批量禁用指定 exe 联网（单次引擎与事务提交，使用确定性 filterKey）
__declspec(dllexport) DWORD __stdcall WfpBlockExeBatch(const wchar_t* const* exePaths, int count) {
    if (count < 0 || (count > 0 && !exePaths)) return ERROR_INVALID_PARAMETER;
    if (count == 0) return ERROR_SUCCESS;

    ExeBlockEntryArray entries;
    if (!entries.Allocate(count)) return ERROR_OUTOFMEMORY;

    for (int i = 0; i < count; ++i) {
        DWORD prepStatus = PrepareExeKeys(exePaths[i], entries.items[i].normPath, entries.items[i].filterKeys);
        if (prepStatus != ERROR_SUCCESS) return prepStatus;

        DWORD appStatus = FwpmGetAppIdFromFileName0(entries.items[i].normPath.data, &entries.items[i].appId);
        if (appStatus != ERROR_SUCCESS) return appStatus;
    }

    HANDLE engine = nullptr;
    DWORD status = OpenEngineAndEnsureSubLayer(&engine);
    if (status != ERROR_SUCCESS) return status;

    status = BeginTransactionWithRetry(engine);
    if (status == ERROR_SUCCESS) {
        for (int i = 0; status == ERROR_SUCCESS && i < count; ++i) {
            status = DeleteFilterKeysInCurrentTxn(engine, entries.items[i].filterKeys);
            if (status != ERROR_SUCCESS) break;

            FWPM_FILTER_CONDITION0 cond = {};
            cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.type = FWP_BYTE_BLOB_TYPE;
            cond.conditionValue.byteBlob = entries.items[i].appId;

            for (int k = 0; k < 4; ++k) {
                FWPM_FILTER0 filter = {};
                filter.filterKey = entries.items[i].filterKeys[k];
                filter.layerKey = BLOCK_LAYERS_ALL[k];
                filter.subLayerKey = SUBLAYER_GUID;
                filter.providerKey = const_cast<GUID*>(&PROVIDER_GUID);
                filter.displayData.name = const_cast<wchar_t*>(INTERNAL_EXE_NAME);
                filter.displayData.description = entries.items[i].normPath.data;
                filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
                filter.action.type = FWP_ACTION_BLOCK;
                filter.weight.type = FWP_UINT8;
                filter.weight.uint8 = WEIGHT_BLOCK;
                filter.numFilterConditions = 1;
                filter.filterCondition = &cond;

                status = FwpmFilterAdd0(engine, &filter, nullptr, nullptr);
                if (status != ERROR_SUCCESS) break;
            }
        }

        if (status == ERROR_SUCCESS) status = FwpmTransactionCommit0(engine);
        else FwpmTransactionAbort0(engine);
    }

    FwpmEngineClose0(engine);
    return status;
}

// 2. 禁用指定 exe 联网
__declspec(dllexport) DWORD __stdcall WfpBlockExe(const wchar_t* exePath) {
    if (!exePath || !*exePath) return ERROR_INVALID_PARAMETER;
    return WfpBlockExeBatch(&exePath, 1);
}

// 3. 批量解除指定 exe 联网限制（O(1) 按确定性 filterKey 删除，文件已删除也有效）
__declspec(dllexport) DWORD __stdcall WfpUnblockExeBatch(const wchar_t* const* exePaths, int count) {
    if (count < 0 || (count > 0 && !exePaths)) return ERROR_INVALID_PARAMETER;
    if (count == 0) return ERROR_SUCCESS;

    ExeBlockEntryArray entries;
    if (!entries.Allocate(count)) return ERROR_OUTOFMEMORY;

    for (int i = 0; i < count; ++i) {
        DWORD prepStatus = PrepareExeKeys(exePaths[i], entries.items[i].normPath, entries.items[i].filterKeys);
        if (prepStatus != ERROR_SUCCESS) return prepStatus;
    }

    HANDLE engine = nullptr;
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (status != ERROR_SUCCESS) return status;

    status = BeginTransactionWithRetry(engine);
    if (status == ERROR_SUCCESS) {
        for (int i = 0; status == ERROR_SUCCESS && i < count; ++i) {
            status = DeleteFilterKeysInCurrentTxn(engine, entries.items[i].filterKeys);
        }

        if (status == ERROR_SUCCESS) status = FwpmTransactionCommit0(engine);
        else FwpmTransactionAbort0(engine);
    }

    FwpmEngineClose0(engine);
    return status;
}

// 4. 解除指定 exe 联网限制
__declspec(dllexport) DWORD __stdcall WfpUnblockExe(const wchar_t* exePath) {
    if (!exePath || !*exePath) return ERROR_INVALID_PARAMETER;
    return WfpUnblockExeBatch(&exePath, 1);
}

// 5. 查询指定 exe 是否已被禁用（O(1) 确定性 filterKey 精确查询，不受 IP 规则数量影响）
__declspec(dllexport) DWORD __stdcall WfpIsExeBlocked(const wchar_t* exePath, int* isBlocked) {
    if (!exePath || !*exePath || !isBlocked) return ERROR_INVALID_PARAMETER;
    *isBlocked = 0;

    WideBuffer normPath;
    GUID filterKeys[4] = {};
    DWORD status = PrepareExeKeys(exePath, normPath, filterKeys);
    if (status != ERROR_SUCCESS) return status;

    HANDLE engine = nullptr;
    status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (status != ERROR_SUCCESS) return status;

    for (int i = 0; i < 4; ++i) {
        FWPM_FILTER0* existingFilter = nullptr;
        status = FwpmFilterGetByKey0(engine, &filterKeys[i], &existingFilter);
        if (status == ERROR_SUCCESS) {
            FwpmFreeMemory0(reinterpret_cast<void**>(&existingFilter));
            *isBlocked = 1;
            break;
        }
        if (status != FWP_E_FILTER_NOT_FOUND) {
            FwpmEngineClose0(engine);
            return status;
        }
        status = ERROR_SUCCESS;
    }

    FwpmEngineClose0(engine);
    return status;
}

// 6. 批量阻断 IPv4 / CIDR（幂等：先清该分组旧 V4 规则，再单次事务写入；count == 0 不创建底层对象）
__declspec(dllexport) DWORD __stdcall WfpBlockIpv4CidrBatch(const wchar_t* groupName, const WfpIpv4Cidr* items, int count) {
    if (count < 0 || (count > 0 && !items)) return ERROR_INVALID_PARAMETER;
    for (int i = 0; i < count; ++i) {
        if (items[i].prefixLength > 32) return ERROR_INVALID_PARAMETER;
    }

    return ExecuteCidrBatch(
        groupName,
        count,
        LayerScope::V4Only,
        BLOCK_LAYERS_V4,
        L"NetBlocker IPv4 Rule",
        [items](int i, FWPM_FILTER_CONDITION0& cond, CidrMaskStorage& storage) {
            UINT8 prefix = items[i].prefixLength;
            // WFP FWP_V4_ADDR_AND_MASK 要求主机字节序，不可调用 htonl
            storage.v4.mask = (prefix == 0) ? 0U : (prefix == 32 ? 0xFFFFFFFFU : (~0U << (32 - prefix)));
            storage.v4.addr = items[i].addrHostOrder & storage.v4.mask;

            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.type = FWP_V4_ADDR_MASK;
            cond.conditionValue.v4AddrMask = &storage.v4;
        });
}

// 7. 批量阻断 IPv6 / CIDR（幂等：先清该分组旧 V6 规则，再单次事务写入；count == 0 不创建底层对象）
__declspec(dllexport) DWORD __stdcall WfpBlockIpv6CidrBatch(const wchar_t* groupName, const WfpIpv6Cidr* items, int count) {
    if (count < 0 || (count > 0 && !items)) return ERROR_INVALID_PARAMETER;
    for (int i = 0; i < count; ++i) {
        if (items[i].prefixLength > 128) return ERROR_INVALID_PARAMETER;
    }

    return ExecuteCidrBatch(
        groupName,
        count,
        LayerScope::V6Only,
        BLOCK_LAYERS_V6,
        L"NetBlocker IPv6 Rule",
        [items](int i, FWPM_FILTER_CONDITION0& cond, CidrMaskStorage& storage) {
            UINT8 prefix = items[i].prefixLength;
            std::memcpy(storage.v6.addr, items[i].addr, 16);
            ZeroIpv6HostBits(storage.v6.addr, prefix);
            storage.v6.prefixLength = prefix;

            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.type = FWP_V6_ADDR_MASK;
            cond.conditionValue.v6AddrMask = &storage.v6;
        });
}

// 8. 按分组名清理规则（带前缀隔离，绝不误删 Loopback 或 Exe 规则）
__declspec(dllexport) DWORD __stdcall WfpClearGroupRules(const wchar_t* groupName) {
    wchar_t internalGroup[256] = {};
    if (!BuildInternalGroupName(groupName, internalGroup, 256)) return ERROR_INVALID_PARAMETER;

    HANDLE engine = nullptr;
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (status != ERROR_SUCCESS) return status;

    status = BeginTransactionWithRetry(engine);
    if (status == ERROR_SUCCESS) {
        status = DeleteProviderFilters(engine, internalGroup, LayerScope::All, false);
        if (status == ERROR_SUCCESS) status = FwpmTransactionCommit0(engine);
        else FwpmTransactionAbort0(engine);
    }

    FwpmEngineClose0(engine);
    return status;
}

// 9. 移除本工具创建的全部规则（含 Loopback、SubLayer、Provider）
__declspec(dllexport) DWORD __stdcall WfpClearAllRules() {
    HANDLE engine = nullptr;
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (status != ERROR_SUCCESS) return status;

    status = BeginTransactionWithRetry(engine);
    if (status == ERROR_SUCCESS) {
        status = DeleteProviderFilters(engine, nullptr, LayerScope::All, false);
        if (status == ERROR_SUCCESS) {
            DWORD s1 = FwpmSubLayerDeleteByKey0(engine, &SUBLAYER_GUID);
            DWORD s2 = FwpmProviderDeleteByKey0(engine, &PROVIDER_GUID);
            bool ok1 = (s1 == ERROR_SUCCESS || s1 == FWP_E_SUBLAYER_NOT_FOUND);
            bool ok2 = (s2 == ERROR_SUCCESS || s2 == FWP_E_PROVIDER_NOT_FOUND);

            if (ok1 && ok2) {
                status = FwpmTransactionCommit0(engine);
            } else {
                status = !ok1 ? s1 : s2;
                FwpmTransactionAbort0(engine);
            }
        } else {
            FwpmTransactionAbort0(engine);
        }
    }

    FwpmEngineClose0(engine);
    return status;
}

} // extern "C"
