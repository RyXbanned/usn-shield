// language: C, file: usn_client.h, target: shared by usnshield_ctl.exe and usnshield_probe.exe
// Header-only usermode client for the usnshield control device. No DOS symbolic link exists, so the
// device is opened directly through NtOpenFile(\Device\<USN_DEVICE_ID>), the same way shroud_ctl does.
#ifndef USN_CLIENT_H
#define USN_CLIENT_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>
#include "config.h"
#include "usn_ioctl.h"
#include "usn_filter_core.h"

#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE 0x00000040
#endif
#ifndef STATUS_PENDING
#define STATUS_PENDING ((LONG)0x00000103L)
#endif

typedef struct _USN_CLIENT_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} USN_CLIENT_UNICODE_STRING, *PUSN_CLIENT_UNICODE_STRING;

typedef struct _USN_CLIENT_OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    PUSN_CLIENT_UNICODE_STRING ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} USN_CLIENT_OBJECT_ATTRIBUTES, *PUSN_CLIENT_OBJECT_ATTRIBUTES;

typedef struct _USN_CLIENT_IO_STATUS_BLOCK {
    union {
        LONG Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} USN_CLIENT_IO_STATUS_BLOCK, *PUSN_CLIENT_IO_STATUS_BLOCK;

LONG NTAPI NtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                      PUSN_CLIENT_OBJECT_ATTRIBUTES ObjectAttributes,
                      PUSN_CLIENT_IO_STATUS_BLOCK IoStatusBlock,
                      ULONG ShareAccess, ULONG OpenOptions);
LONG NTAPI NtDeviceIoControlFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                 PUSN_CLIENT_IO_STATUS_BLOCK IoStatusBlock, ULONG IoControlCode,
                                 PVOID InputBuffer, ULONG InputBufferLength,
                                 PVOID OutputBuffer, ULONG OutputBufferLength);
LONG NTAPI NtClose(HANDLE Handle);

static inline HANDLE usn_open_ctl(int report_error) {
    static const wchar_t device_path[] = USN_DEVICE_NAME;
    UNREFERENCED_PARAMETER(report_error);
    USN_CLIENT_UNICODE_STRING name;
    name.Buffer = (PWSTR)device_path;
    name.Length = (USHORT)(wcslen(device_path) * sizeof(WCHAR));
    name.MaximumLength = (USHORT)((wcslen(device_path) + 1) * sizeof(WCHAR));

    USN_CLIENT_OBJECT_ATTRIBUTES oa;
    ZeroMemory(&oa, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &name;
    oa.Attributes = 0x00000040; // OBJ_CASE_INSENSITIVE

    USN_CLIENT_IO_STATUS_BLOCK iosb;
    ZeroMemory(&iosb, sizeof(iosb));
    HANDLE handle = NULL;
    LONG status = NtOpenFile(&handle, GENERIC_READ | GENERIC_WRITE, &oa, &iosb,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_NON_DIRECTORY_FILE);
    if (status < 0 || handle == NULL) {
        if (report_error) {
            fwprintf(stderr, L"open %ls failed: NTSTATUS 0x%08lX (driver loaded and elevated?)\n",
                     device_path, (unsigned long)status);
        }
        return INVALID_HANDLE_VALUE;
    }
    return handle;
}

static inline LONG usn_ctl_ioctl(HANDLE device, ULONG code, void* input, ULONG input_len,
                          void* output, ULONG output_len, ULONG* bytes_out) {
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (event == NULL) return (LONG)0xC0000001L;
    USN_CLIENT_IO_STATUS_BLOCK iosb;
    ZeroMemory(&iosb, sizeof(iosb));
    LONG status = NtDeviceIoControlFile(device, event, NULL, NULL, &iosb, code,
                                        input, input_len, output, output_len);
    if (status == STATUS_PENDING) {
        DWORD wait = WaitForSingleObject(event, 15000);
        if (wait == WAIT_OBJECT_0) status = iosb.Status;
        else status = (LONG)0xC0000002L; // STATUS_NOT_IMPLEMENTED / no completion
    }
    CloseHandle(event);
    if (bytes_out != NULL) *bytes_out = (ULONG)iosb.Information;
    return status;
}

static inline LONG usn_get_stats(HANDLE device, usn_stats* out) {
    ZeroMemory(out, sizeof(*out));
    return usn_ctl_ioctl(device, USN_IOCTL_GET_STATS, NULL, 0, out, (ULONG)sizeof(*out), NULL);
}

static inline LONG usn_add_values(HANDLE device, ULONG code, const usn_u64* values, ULONG count,
                           usn_stats* out_stats) {
    LONG status = 0;
    if (count == 0) return usn_get_stats(device, out_stats);
    while (count > 0) {
        ULONG batch = count > USN_IOCTL_MAX_BATCH ? USN_IOCTL_MAX_BATCH : count;
        status = usn_ctl_ioctl(device, code, (void*)values, batch * USN_IOCTL_ELEMENT_SIZE,
                               out_stats, out_stats ? (ULONG)sizeof(*out_stats) : 0, NULL);
        if (status < 0) break;
        values += batch;
        count -= batch;
    }
    return status;
}

static inline LONG usn_set_enable(HANDLE device, int enabled, usn_stats* out_stats) {
    usn_u32 value = enabled ? 1u : 0u;
    return usn_ctl_ioctl(device, USN_IOCTL_SET_ENABLE, &value, (ULONG)sizeof(value),
                         out_stats, out_stats ? (ULONG)sizeof(*out_stats) : 0, NULL);
}

static inline LONG usn_refresh(HANDLE device, usn_stats* out_stats) {
    return usn_ctl_ioctl(device, USN_IOCTL_REFRESH, NULL, 0,
                         out_stats, out_stats ? (ULONG)sizeof(*out_stats) : 0, NULL);
}

static inline LONG usn_finalize(HANDLE device, usn_stats* out_stats) {
    return usn_ctl_ioctl(device, USN_IOCTL_FINALIZE, NULL, 0,
                         out_stats, out_stats ? (ULONG)sizeof(*out_stats) : 0, NULL);
}

static inline LONG usn_arm_unload(HANDLE device, usn_stats* out_stats) {
    return usn_ctl_ioctl(device, USN_IOCTL_ARM_UNLOAD, NULL, 0,
                         out_stats, out_stats ? (ULONG)sizeof(*out_stats) : 0, NULL);
}

static inline LONG usn_add_substr(HANDLE device, const wchar_t* text, usn_stats* out_stats) {
    size_t len = wcslen(text);
    if (len == 0 || len > (size_t)USN_SUBSTR_MAX) return (LONG)0xC000000DL;
    return usn_ctl_ioctl(device, USN_IOCTL_ADD_SUBSTR, (void*)text, (ULONG)(len * sizeof(wchar_t)),
                         out_stats, out_stats ? (ULONG)sizeof(*out_stats) : 0, NULL);
}

static inline LONG usn_add_path_rule(HANDLE device, const wchar_t* prefix, usn_stats* out_stats) {
    size_t len = wcslen(prefix);
    if (len < 2 || len > (size_t)USN_PATH_MAX) return (LONG)0xC000000DL;
    return usn_ctl_ioctl(device, USN_IOCTL_ADD_PATH, (void*)prefix, (ULONG)(len * sizeof(wchar_t)),
                         out_stats, out_stats ? (ULONG)sizeof(*out_stats) : 0, NULL);
}

static inline LONG usn_set_policy(HANDLE device, usn_u32 flags, usn_stats* out_stats) {
    return usn_ctl_ioctl(device, USN_IOCTL_SET_POLICY, &flags, (ULONG)sizeof(flags),
                         out_stats, out_stats ? (ULONG)sizeof(*out_stats) : 0, NULL);
}

static inline LONG usn_clear(HANDLE device, usn_stats* out_stats) {
    return usn_ctl_ioctl(device, USN_IOCTL_CLEAR, NULL, 0,
                         out_stats, out_stats ? (ULONG)sizeof(*out_stats) : 0, NULL);
}

static inline LONG usn_scan_bam(HANDLE device, usn_residue_report* out) {
    ZeroMemory(out, sizeof(*out));
    ULONG bytes = 0;
    return usn_ctl_ioctl(device, USN_IOCTL_SCAN_BAM, NULL, 0, out, (ULONG)sizeof(*out), &bytes);
}

static inline LONG usn_queue_delete(HANDLE device, const wchar_t* nt_path, usn_stats* out_stats) {
    size_t len = wcslen(nt_path);
    if (len < 2 || len > (size_t)USN_PATH_MAX) return (LONG)0xC000000DL;
    return usn_ctl_ioctl(device, USN_IOCTL_QUEUE_DELETE, (void*)nt_path, (ULONG)(len * sizeof(wchar_t)),
                         out_stats, out_stats ? (ULONG)sizeof(*out_stats) : 0, NULL);
}

static inline usn_u64 usn_hash_wide_basename(const wchar_t* input) {
    const wchar_t* base = input;
    for (const wchar_t* p = input; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') base = p + 1;
    }
    size_t chars = wcslen(base);
    return usn_hash_name((const usn_u16*)base, (usn_u16)(chars * sizeof(wchar_t)));
}

#endif
