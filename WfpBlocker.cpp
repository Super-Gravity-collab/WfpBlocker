#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>
#include <fwpmu.h>
#include <cstdlib>
#include <cstring>
#include <cwchar>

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

#pragma pack(push, 1)
struct WfpIpv4Cidr {
    UINT32 addrHostOrder; // 注意：WFP FWP_V4_ADDR_MASK 要求主机字节序
    UINT8 prefixLength;
};

struct WfpIpv6Cidr {
    UINT8 addr[16];       // 注意：WFP FWP_V6_ADDR_MASK 要求网络字节序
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

enum class LayerScope { All, V4Only, V6Only };

static bool IsLayerInScope(const GUID& layer, LayerScope scope) {
    if (scope == LayerScope::All) return true;
    if (scope == LayerScope::V4Only) {
        return layer == FWPM_LAYER_ALE_AUTH_CONNECT_V4 || layer == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    }
    return layer == FWPM_LAYER_ALE_AUTH_CONNECT_V6 || layer == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
}

// 事务开启带并发冲突重试
static DWORD BeginTransactionWithRetry(HANDLE engine) {
    DWORD status = ERROR_SUCCESS;
    for (int i = 0; i < 6; ++i) {
        status = FwpmTransactionBegin0(engine, 0);
        if (status != FWP_E_TXN_IN_PROGRESS) return status;
        Sleep(50);
    }
    return status;
}

// 路径规范化（相对路径 -> 完整路径 -> 长路径）
static void NormalizePath(const wchar_t* input, wchar_t* outBuf, DWORD outLen) {
    wchar_t fullBuf[MAX_PATH * 2] = {};
    DWORD n = GetFullPathNameW(input, MAX_PATH * 2, fullBuf, nullptr);
    const wchar_t* src = (n > 0 && n < MAX_PATH * 2) ? fullBuf : input;

    DWORD ln = GetLongPathNameW(src, outBuf, outLen);
    if (ln == 0 || ln >= outLen) {
        wcsncpy_s(outBuf, outLen, src, _TRUNCATE);
    }
}

// 构造带隔离前缀的内部组名
static bool BuildInternalGroupName(const wchar_t* groupName, wchar_t* outBuf, size_t outLen) {
    if (!groupName || !*groupName) return false;
    int written = _snwprintf_s(outBuf, outLen, _TRUNCATE, L"%s%s", INTERNAL_GROUP_PREFIX, groupName);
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

static bool IsSameAppId(const FWP_BYTE_BLOB* a, const FWP_BYTE_BLOB* b) {
    if (!a || !b || a->size != b->size) return false;
    return std::memcmp(a->data, b->data, a->size) == 0;
}

// 打开引擎并幂等确保 Provider、SubLayer 及 4 条 Loopback 放行规则均存在
static DWORD OpenEngineAndEnsureSubLayer(HANDLE* engine) {
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, engine);
    if (status != ERROR_SUCCESS) return status;

    bool needProvider = false;
    bool needSubLayer = false;
    bool needLoopback[4] = {};
    bool anyLoopbackMissing = false;

    FWPM_PROVIDER0* existingProvider = nullptr;
    status = FwpmProviderGetByKey0(*engine, &PROVIDER_GUID, &existingProvider);
    if (status == FWP_E_PROVIDER_NOT_FOUND) {
        needProvider = true;
    } else if (status == ERROR_SUCCESS) {
        FwpmFreeMemory0(reinterpret_cast<void**>(&existingProvider));
    } else {
        FwpmEngineClose0(*engine);
        *engine = nullptr;
        return status;
    }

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
static DWORD ProcessFilters(
    HANDLE engine,
    const FWP_BYTE_BLOB* targetAppId,
    const wchar_t* fallbackExePath,
    const wchar_t* internalGroupName,
    LayerScope scope,
    bool onlyBlockAction,
    bool deleteMatches,
    bool* foundAny)
{
    if (foundAny) *foundAny = false;

    FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate = {};
    enumTemplate.providerKey = const_cast<GUID*>(&PROVIDER_GUID);
    enumTemplate.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
    enumTemplate.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME;
    enumTemplate.actionMask = 0xFFFFFFFF;

    HANDLE enumHandle = nullptr;
    DWORD status = FwpmFilterCreateEnumHandle0(engine, &enumTemplate, &enumHandle);
    if (status != ERROR_SUCCESS) return status;

    FilterIdList idsToDelete;
    bool matchAll = (targetAppId == nullptr && fallbackExePath == nullptr && internalGroupName == nullptr);

    while (true) {
        FWPM_FILTER0** filters = nullptr;
        UINT32 numReturned = 0;
        status = FwpmFilterEnum0(engine, enumHandle, 100, &filters, &numReturned);
        if (status != ERROR_SUCCESS || numReturned == 0) break;

        for (UINT32 i = 0; i < numReturned; ++i) {
            FWPM_FILTER0* f = filters[i];
            if (!f || f->subLayerKey != SUBLAYER_GUID) continue;
            if (!IsLayerInScope(f->layerKey, scope)) continue;
            if (onlyBlockAction && f->action.type != FWP_ACTION_BLOCK) continue;

            bool matched = matchAll;
            if (!matched && internalGroupName != nullptr) {
                if (f->displayData.name && std::wcscmp(f->displayData.name, internalGroupName) == 0) {
                    matched = true;
                }
            } else if (!matched && targetAppId != nullptr) {
                for (UINT32 c = 0; c < f->numFilterConditions; ++c) {
                    if (f->filterCondition[c].fieldKey == FWPM_CONDITION_ALE_APP_ID &&
                        f->filterCondition[c].conditionValue.type == FWP_BYTE_BLOB_TYPE &&
                        IsSameAppId(f->filterCondition[c].conditionValue.byteBlob, targetAppId)) {
                        matched = true;
                        break;
                    }
                }
            } else if (!matched && fallbackExePath != nullptr) {
                if (f->displayData.name && std::wcscmp(f->displayData.name, INTERNAL_EXE_NAME) == 0 &&
                    f->displayData.description && _wcsicmp(f->displayData.description, fallbackExePath) == 0) {
                    matched = true;
                }
            }

            if (matched) {
                if (foundAny) *foundAny = true;
                if (deleteMatches) {
                    if (!idsToDelete.Push(f->filterId)) {
                        status = ERROR_OUTOFMEMORY;
                        break;
                    }
                }
            }
        }

        FwpmFreeMemory0(reinterpret_cast<void**>(&filters));
        if (status != ERROR_SUCCESS) break;
        if (!deleteMatches && foundAny && *foundAny) break;
    }

    FwpmFilterDestroyEnumHandle0(engine, enumHandle);
    if (status != ERROR_SUCCESS) return status;

    if (deleteMatches) {
        for (size_t i = 0; i < idsToDelete.count; ++i) {
            DWORD delStatus = FwpmFilterDeleteById0(engine, idsToDelete.data[i]);
            if (delStatus != ERROR_SUCCESS && delStatus != FWP_E_FILTER_NOT_FOUND) {
                return delStatus;
            }
        }
    }

    return ERROR_SUCCESS;
}

extern "C" {

// 1. 禁用指定 exe 联网
__declspec(dllexport) DWORD __stdcall WfpBlockExe(const wchar_t* exePath) {
    if (!exePath || !*exePath) return ERROR_INVALID_PARAMETER;

    wchar_t normPath[MAX_PATH * 2] = {};
    NormalizePath(exePath, normPath, MAX_PATH * 2);

    FWP_BYTE_BLOB* appId = nullptr;
    DWORD status = FwpmGetAppIdFromFileName0(normPath, &appId);
    if (status != ERROR_SUCCESS) return status;

    HANDLE engine = nullptr;
    status = OpenEngineAndEnsureSubLayer(&engine);
    if (status != ERROR_SUCCESS) {
        FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
        return status;
    }

    status = BeginTransactionWithRetry(engine);
    if (status == ERROR_SUCCESS) {
        status = ProcessFilters(engine, appId, nullptr, nullptr, LayerScope::All, true, true, nullptr);

        if (status == ERROR_SUCCESS) {
            FWPM_FILTER_CONDITION0 cond = {};
            cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.type = FWP_BYTE_BLOB_TYPE;
            cond.conditionValue.byteBlob = appId;

            for (const auto& layer : BLOCK_LAYERS_ALL) {
                FWPM_FILTER0 filter = {};
                filter.layerKey = layer;
                filter.subLayerKey = SUBLAYER_GUID;
                filter.providerKey = const_cast<GUID*>(&PROVIDER_GUID);
                filter.displayData.name = const_cast<wchar_t*>(INTERNAL_EXE_NAME);
                filter.displayData.description = normPath;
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
    FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
    return status;
}

// 2. 解除指定 exe 联网限制（文件已被删除时自动回退按路径描述清理）
__declspec(dllexport) DWORD __stdcall WfpUnblockExe(const wchar_t* exePath) {
    if (!exePath || !*exePath) return ERROR_INVALID_PARAMETER;

    wchar_t normPath[MAX_PATH * 2] = {};
    NormalizePath(exePath, normPath, MAX_PATH * 2);

    FWP_BYTE_BLOB* appId = nullptr;
    DWORD appStatus = FwpmGetAppIdFromFileName0(normPath, &appId);
    const wchar_t* fallbackPath = (appStatus == ERROR_SUCCESS) ? nullptr : normPath;

    HANDLE engine = nullptr;
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (status != ERROR_SUCCESS) {
        if (appId) FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
        return status;
    }

    status = BeginTransactionWithRetry(engine);
    if (status == ERROR_SUCCESS) {
        status = ProcessFilters(engine, appId, fallbackPath, nullptr, LayerScope::All, true, true, nullptr);
        if (status == ERROR_SUCCESS) status = FwpmTransactionCommit0(engine);
        else FwpmTransactionAbort0(engine);
    }

    FwpmEngineClose0(engine);
    if (appId) FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
    return status;
}

// 3. 查询指定 exe 是否已被禁用（仅匹配 BLOCK 规则，文件不存在时回退按路径描述查询）
__declspec(dllexport) DWORD __stdcall WfpIsExeBlocked(const wchar_t* exePath, int* isBlocked) {
    if (!exePath || !*exePath || !isBlocked) return ERROR_INVALID_PARAMETER;
    *isBlocked = 0;

    wchar_t normPath[MAX_PATH * 2] = {};
    NormalizePath(exePath, normPath, MAX_PATH * 2);

    FWP_BYTE_BLOB* appId = nullptr;
    DWORD appStatus = FwpmGetAppIdFromFileName0(normPath, &appId);
    const wchar_t* fallbackPath = (appStatus == ERROR_SUCCESS) ? nullptr : normPath;

    HANDLE engine = nullptr;
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (status != ERROR_SUCCESS) {
        if (appId) FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
        return status;
    }

    bool found = false;
    status = ProcessFilters(engine, appId, fallbackPath, nullptr, LayerScope::All, true, false, &found);
    *isBlocked = found ? 1 : 0;

    FwpmEngineClose0(engine);
    if (appId) FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
    return status;
}

// 4. 批量阻断 IPv4 / CIDR（幂等：先清该分组旧 V4 规则，再单次事务写入）
__declspec(dllexport) DWORD __stdcall WfpBlockIpv4CidrBatch(const wchar_t* groupName, const WfpIpv4Cidr* items, int count) {
    wchar_t internalGroup[256] = {};
    if (!BuildInternalGroupName(groupName, internalGroup, 256) || (count > 0 && !items) || count < 0) {
        return ERROR_INVALID_PARAMETER;
    }

    HANDLE engine = nullptr;
    DWORD status = OpenEngineAndEnsureSubLayer(&engine);
    if (status != ERROR_SUCCESS) return status;

    status = BeginTransactionWithRetry(engine);
    if (status == ERROR_SUCCESS) {
        status = ProcessFilters(engine, nullptr, nullptr, internalGroup, LayerScope::V4Only, true, true, nullptr);

        for (int i = 0; status == ERROR_SUCCESS && i < count; ++i) {
            UINT8 prefix = items[i].prefixLength;
            if (prefix > 32) {
                status = ERROR_INVALID_PARAMETER;
                break;
            }

            // WFP FWP_V4_ADDR_AND_MASK 要求主机字节序，不可调用 htonl
            FWP_V4_ADDR_AND_MASK v4Mask = {};
            v4Mask.mask = (prefix == 0) ? 0U : (prefix == 32 ? 0xFFFFFFFFU : (~0U << (32 - prefix)));
            v4Mask.addr = items[i].addrHostOrder & v4Mask.mask;

            FWPM_FILTER_CONDITION0 cond = {};
            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.type = FWP_V4_ADDR_MASK;
            cond.conditionValue.v4AddrMask = &v4Mask;

            for (const auto& layer : BLOCK_LAYERS_V4) {
                FWPM_FILTER0 filter = {};
                filter.layerKey = layer;
                filter.subLayerKey = SUBLAYER_GUID;
                filter.providerKey = const_cast<GUID*>(&PROVIDER_GUID);
                filter.displayData.name = internalGroup;
                filter.displayData.description = const_cast<wchar_t*>(L"NetBlocker IPv4 Rule");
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

// 5. 批量阻断 IPv6 / CIDR（幂等：先清该分组旧 V6 规则，再单次事务写入）
__declspec(dllexport) DWORD __stdcall WfpBlockIpv6CidrBatch(const wchar_t* groupName, const WfpIpv6Cidr* items, int count) {
    wchar_t internalGroup[256] = {};
    if (!BuildInternalGroupName(groupName, internalGroup, 256) || (count > 0 && !items) || count < 0) {
        return ERROR_INVALID_PARAMETER;
    }

    HANDLE engine = nullptr;
    DWORD status = OpenEngineAndEnsureSubLayer(&engine);
    if (status != ERROR_SUCCESS) return status;

    status = BeginTransactionWithRetry(engine);
    if (status == ERROR_SUCCESS) {
        status = ProcessFilters(engine, nullptr, nullptr, internalGroup, LayerScope::V6Only, true, true, nullptr);

        for (int i = 0; status == ERROR_SUCCESS && i < count; ++i) {
            UINT8 prefix = items[i].prefixLength;
            if (prefix > 128) {
                status = ERROR_INVALID_PARAMETER;
                break;
            }

            FWP_V6_ADDR_AND_MASK v6Mask = {};
            std::memcpy(v6Mask.addr, items[i].addr, 16);
            ZeroIpv6HostBits(v6Mask.addr, prefix);
            v6Mask.prefixLength = prefix;

            FWPM_FILTER_CONDITION0 cond = {};
            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.type = FWP_V6_ADDR_MASK;
            cond.conditionValue.v6AddrMask = &v6Mask;

            for (const auto& layer : BLOCK_LAYERS_V6) {
                FWPM_FILTER0 filter = {};
                filter.layerKey = layer;
                filter.subLayerKey = SUBLAYER_GUID;
                filter.providerKey = const_cast<GUID*>(&PROVIDER_GUID);
                filter.displayData.name = internalGroup;
                filter.displayData.description = const_cast<wchar_t*>(L"NetBlocker IPv6 Rule");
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

// 6. 按分组名清理规则（带前缀隔离，绝不误删 Loopback 或 Exe 规则）
__declspec(dllexport) DWORD __stdcall WfpClearGroupRules(const wchar_t* groupName) {
    wchar_t internalGroup[256] = {};
    if (!BuildInternalGroupName(groupName, internalGroup, 256)) return ERROR_INVALID_PARAMETER;

    HANDLE engine = nullptr;
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (status != ERROR_SUCCESS) return status;

    status = BeginTransactionWithRetry(engine);
    if (status == ERROR_SUCCESS) {
        status = ProcessFilters(engine, nullptr, nullptr, internalGroup, LayerScope::All, false, true, nullptr);
        if (status == ERROR_SUCCESS) status = FwpmTransactionCommit0(engine);
        else FwpmTransactionAbort0(engine);
    }

    FwpmEngineClose0(engine);
    return status;
}

// 7. 移除本工具创建的全部规则（含 Loopback、SubLayer、Provider）
__declspec(dllexport) DWORD __stdcall WfpClearAllRules() {
    HANDLE engine = nullptr;
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (status != ERROR_SUCCESS) return status;

    status = BeginTransactionWithRetry(engine);
    if (status == ERROR_SUCCESS) {
        status = ProcessFilters(engine, nullptr, nullptr, nullptr, LayerScope::All, false, true, nullptr);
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