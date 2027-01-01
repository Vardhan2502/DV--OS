#pragma once
#include <stdint.h>
#include <stddef.h>

#define EFIAPI

typedef uint64_t EFI_STATUS;
typedef uint64_t UINTN;
typedef int64_t  INTN;
typedef uint64_t EFI_PHYSICAL_ADDRESS;
typedef uint64_t EFI_VIRTUAL_ADDRESS;
typedef uint16_t CHAR16;
typedef uint8_t  BOOLEAN;
typedef void    *EFI_HANDLE;
typedef void    *EFI_EVENT;

#define EFI_ERROR_MASK        0x8000000000000000ULL
#define EFI_ERROR(s)          (((s) & EFI_ERROR_MASK) != 0)

#define EFI_SUCCESS           0x0000000000000000ULL
#define EFI_INVALID_PARAMETER (EFI_ERROR_MASK | 2ULL)
#define EFI_BUFFER_TOO_SMALL  (EFI_ERROR_MASK | 5ULL)
#define EFI_NOT_READY         (EFI_ERROR_MASK | 6ULL)
#define EFI_NOT_FOUND         (EFI_ERROR_MASK | 14ULL)

#define EFI_SCAN_UP           0x01U
#define EFI_SCAN_DOWN         0x02U
#define EFI_SCAN_ESC          0x17U

#define EFI_TEXT_ATTR(fg, bg) (((UINTN)(bg) << 4) | ((UINTN)(fg) & 0x0FU))
#define EFI_BLACK             0x00U
#define EFI_BLUE              0x01U
#define EFI_GREEN             0x02U
#define EFI_CYAN              0x03U
#define EFI_RED               0x04U
#define EFI_LIGHTGRAY         0x07U
#define EFI_DARKGRAY          0x08U
#define EFI_LIGHTBLUE         0x09U
#define EFI_LIGHTCYAN         0x0BU
#define EFI_LIGHTRED          0x0CU
#define EFI_YELLOW            0x0EU
#define EFI_WHITE             0x0FU

#define EFI_FILE_MODE_READ    0x0000000000000001ULL

typedef struct {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
} EFI_GUID;

static const EFI_GUID EFI_LOADED_IMAGE_PROTOCOL_GUID __attribute__((unused)) = {
    0x5b1b31a1, 0x9562, 0x11d2, {0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b}
};

static const EFI_GUID EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID __attribute__((unused)) = {
    0x964e5b22, 0x6459, 0x11d2, {0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b}
};

static const EFI_GUID EFI_FILE_INFO_ID __attribute__((unused)) = {
    0x09576e92, 0x6d3f, 0x11d2, {0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b}
};

static const EFI_GUID EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID __attribute__((unused)) = {
    0x9042a9de, 0x23dc, 0x4a38, {0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a}
};

static const EFI_GUID EFI_ACPI_20_TABLE_GUID __attribute__((unused)) = {
    0x8868e871, 0xe4f1, 0x11d3, {0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81}
};

static const EFI_GUID EFI_ACPI_TABLE_GUID __attribute__((unused)) = {
    0xeb9d2d30, 0x2d88, 0x11d3, {0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d}
};

static const EFI_GUID EFI_SMBIOS_TABLE_GUID __attribute__((unused)) = {
    0xeb9d2d31, 0x2d88, 0x11d3, {0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d}
};

static const EFI_GUID EFI_SMBIOS3_TABLE_GUID __attribute__((unused)) = {
    0xf2fd1544, 0x9794, 0x4a2c, {0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94}
};

static const EFI_GUID EFI_TCG2_PROTOCOL_GUID __attribute__((unused)) = {
    0x607f766c, 0x7455, 0x42be, {0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f}
};

typedef struct {
    uint64_t Signature;
    uint32_t Revision;
    uint32_t HeaderSize;
    uint32_t CRC32;
    uint32_t Reserved;
} EFI_TABLE_HEADER;

typedef struct {
    EFI_GUID VendorGuid;
    void    *VendorTable;
} EFI_CONFIGURATION_TABLE;

typedef enum {
    AllocateAnyPages   = 0,
    AllocateMaxAddress = 1,
    AllocateAddress    = 2,
} EFI_ALLOCATE_TYPE;

typedef enum {
    EfiReservedMemoryType      = 0,
    EfiLoaderCode              = 1,
    EfiLoaderData              = 2,
    EfiBootServicesCode        = 3,
    EfiBootServicesData        = 4,
    EfiRuntimeServicesCode     = 5,
    EfiRuntimeServicesData     = 6,
    EfiConventionalMemory      = 7,
    EfiUnusableMemory          = 8,
    EfiACPIReclaimMemory       = 9,
    EfiACPIMemoryNVS           = 10,
    EfiMemoryMappedIO          = 11,
    EfiMemoryMappedIOPortSpace = 12,
    EfiPalCode                 = 13,
    EfiPersistentMemory        = 14,
} EFI_MEMORY_TYPE;

typedef struct {
    uint32_t             Type;
    uint32_t             Pad;
    EFI_PHYSICAL_ADDRESS PhysicalStart;
    EFI_VIRTUAL_ADDRESS  VirtualStart;
    uint64_t             NumberOfPages;
    uint64_t             Attribute;
} EFI_MEMORY_DESCRIPTOR;

typedef struct {
    uint16_t Year;
    uint8_t  Month;
    uint8_t  Day;
    uint8_t  Hour;
    uint8_t  Minute;
    uint8_t  Second;
    uint8_t  Pad1;
    uint32_t Nanosecond;
    int16_t  TimeZone;
    uint8_t  Daylight;
    uint8_t  Pad2;
} EFI_TIME;

typedef struct {
    uint16_t ScanCode;
    CHAR16   UnicodeChar;
} EFI_INPUT_KEY;

typedef struct EFI_SIMPLE_TEXT_INPUT_PROTOCOL EFI_SIMPLE_TEXT_INPUT_PROTOCOL;
struct EFI_SIMPLE_TEXT_INPUT_PROTOCOL {
    EFI_STATUS (EFIAPI *Reset)(EFI_SIMPLE_TEXT_INPUT_PROTOCOL *This, BOOLEAN ExtendedVerification);
    EFI_STATUS (EFIAPI *ReadKeyStroke)(EFI_SIMPLE_TEXT_INPUT_PROTOCOL *This, EFI_INPUT_KEY *Key);
    EFI_EVENT WaitForKey;
};

typedef struct EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;
struct EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
    void *Reset;
    EFI_STATUS (EFIAPI *OutputString)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, CHAR16 *String);
    void *TestString;
    void *QueryMode;
    void *SetMode;
    EFI_STATUS (EFIAPI *SetAttribute)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, UINTN Attribute);
    EFI_STATUS (EFIAPI *ClearScreen)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This);
    EFI_STATUS (EFIAPI *SetCursorPosition)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, UINTN Column, UINTN Row);
    EFI_STATUS (EFIAPI *EnableCursor)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, BOOLEAN Visible);
    void *Mode;
};

typedef enum {
    EfiResetCold             = 0,
    EfiResetWarm             = 1,
    EfiResetShutdown         = 2,
    EfiResetPlatformSpecific = 3,
} EFI_RESET_TYPE;

typedef struct {
    EFI_TABLE_HEADER Hdr;                                                                                /* 0x00 */
    void *GetTime;                                                                                       /* 0x18 */
    void *SetTime;                                                                                       /* 0x20 */
    void *GetWakeupTime;                                                                                 /* 0x28 */
    void *SetWakeupTime;                                                                                 /* 0x30 */
    void *SetVirtualAddressMap;                                                                          /* 0x38 */
    void *ConvertPointer;                                                                                /* 0x40 */
    void *GetVariable;                                                                                   /* 0x48 */
    void *GetNextVariableName;                                                                           /* 0x50 */
    void *SetVariable;                                                                                   /* 0x58 */
    void *GetNextHighMonotonicCount;                                                                     /* 0x60 */
    void (EFIAPI *ResetSystem)(uint32_t ResetType, EFI_STATUS ResetStatus,
                               UINTN DataSize, void *ResetData);                                         /* 0x68 */
} EFI_RUNTIME_SERVICES;

typedef struct EFI_BOOT_SERVICES EFI_BOOT_SERVICES;
struct EFI_BOOT_SERVICES {
    EFI_TABLE_HEADER Hdr;                                                                                /* 0x000 */
    void *RaiseTPL;                                                                                      /* 0x018 (0) */
    void *RestoreTPL;                                                                                    /* 0x020 (1) */
    EFI_STATUS (EFIAPI *AllocatePages)(uint32_t Type, uint32_t MemoryType, UINTN Pages,
                                       EFI_PHYSICAL_ADDRESS *Memory);                                    /* 0x028 (2) */
    EFI_STATUS (EFIAPI *FreePages)(EFI_PHYSICAL_ADDRESS Memory, UINTN Pages);                            /* 0x030 (3) */
    EFI_STATUS (EFIAPI *GetMemoryMap)(UINTN *MemoryMapSize, EFI_MEMORY_DESCRIPTOR *MemoryMap,
                                      UINTN *MapKey, UINTN *DescriptorSize, uint32_t *DescriptorVersion);/* 0x038 (4) */
    EFI_STATUS (EFIAPI *AllocatePool)(uint32_t PoolType, UINTN Size, void **Buffer);                     /* 0x040 (5) */
    EFI_STATUS (EFIAPI *FreePool)(void *Buffer);                                                         /* 0x048 (6) */
    void *CreateEvent;                                                                                   /* 0x050 (7) */
    void *SetTimer;                                                                                      /* 0x058 (8) */
    void *WaitForEvent;                                                                                  /* 0x060 (9) */
    void *SignalEvent;                                                                                   /* 0x068 (10) */
    void *CloseEvent;                                                                                    /* 0x070 (11) */
    void *CheckEvent;                                                                                    /* 0x078 (12) */
    void *InstallProtocolInterface;                                                                      /* 0x080 (13) */
    void *ReinstallProtocolInterface;                                                                    /* 0x088 (14) */
    void *UninstallProtocolInterface;                                                                    /* 0x090 (15) */
    EFI_STATUS (EFIAPI *HandleProtocol)(EFI_HANDLE Handle, const EFI_GUID *Protocol, void **Interface);  /* 0x098 (16) */
    void *Reserved;                                                                                      /* 0x0A0 (17) CRITICAL: do not omit! */
    void *RegisterProtocolNotify;                                                                        /* 0x0A8 (18) */
    void *LocateHandle;                                                                                  /* 0x0B0 (19) */
    void *LocateDevicePath;                                                                              /* 0x0B8 (20) */
    void *InstallConfigurationTable;                                                                     /* 0x0C0 (21) */
    void *LoadImage;                                                                                     /* 0x0C8 (22) */
    void *StartImage;                                                                                    /* 0x0D0 (23) */
    void *Exit;                                                                                          /* 0x0D8 (24) */
    void *UnloadImage;                                                                                   /* 0x0E0 (25) */
    EFI_STATUS (EFIAPI *ExitBootServices)(EFI_HANDLE ImageHandle, UINTN MapKey);                         /* 0x0E8 (26) */
    void *GetNextMonotonicCount;                                                                         /* 0x0F0 (27) */
    EFI_STATUS (EFIAPI *Stall)(UINTN Microseconds);                                                      /* 0x0F8 (28) */
    EFI_STATUS (EFIAPI *SetWatchdogTimer)(UINTN Timeout, uint64_t WatchdogCode, UINTN DataSize,
                                          CHAR16 *WatchdogData);                                         /* 0x100 (29) */
    void *ConnectController;                                                                             /* 0x108 (30) */
    void *DisconnectController;                                                                          /* 0x110 (31) */
    void *OpenProtocol;                                                                                  /* 0x118 (32) */
    void *CloseProtocol;                                                                                 /* 0x120 (33) */
    void *OpenProtocolInformation;                                                                       /* 0x128 (34) */
    void *ProtocolsPerHandle;                                                                            /* 0x130 (35) */
    void *LocateHandleBuffer;                                                                            /* 0x138 (36) */
    EFI_STATUS (EFIAPI *LocateProtocol)(const EFI_GUID *Protocol, void *Registration, void **Interface); /* 0x140 (37) */
    void *InstallMultipleProtocolInterfaces;                                                             /* 0x148 (38) */
    void *UninstallMultipleProtocolInterfaces;                                                           /* 0x150 (39) */
    void *CalculateCrc32;                                                                                /* 0x158 (40) */
    void *CopyMem;                                                                                       /* 0x160 (41) */
    void *SetMem;                                                                                        /* 0x168 (42) */
    void *CreateEventEx;                                                                                 /* 0x170 (43) */
};

typedef struct {
    EFI_TABLE_HEADER                 Hdr;                  /* 0x00 */
    CHAR16                          *FirmwareVendor;       /* 0x18 */
    uint32_t                         FirmwareRevision;     /* 0x20 */
    uint32_t                         Pad;                  /* 0x24 */
    EFI_HANDLE                       ConsoleInHandle;      /* 0x28 */
    EFI_SIMPLE_TEXT_INPUT_PROTOCOL  *ConIn;                /* 0x30 */
    EFI_HANDLE                       ConsoleOutHandle;     /* 0x38 */
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *ConOut;               /* 0x40 */
    EFI_HANDLE                       StandardErrorHandle;  /* 0x48 */
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *StdErr;               /* 0x50 */
    EFI_RUNTIME_SERVICES            *RuntimeServices;      /* 0x58 */
    EFI_BOOT_SERVICES               *BootServices;         /* 0x60 */
    UINTN                            NumberOfTableEntries; /* 0x68 */
    EFI_CONFIGURATION_TABLE         *ConfigurationTable;   /* 0x70 */
} EFI_SYSTEM_TABLE;

typedef struct {
    uint32_t          Revision;        /* 0x00 */
    uint32_t          Pad0;            /* 0x04 */
    EFI_HANDLE        ParentHandle;    /* 0x08 */
    EFI_SYSTEM_TABLE *SystemTable;     /* 0x10 */
    EFI_HANDLE        DeviceHandle;    /* 0x18 */
    void             *FilePath;        /* 0x20 */
    void             *Reserved;        /* 0x28 */
    uint32_t          LoadOptionsSize; /* 0x30 */
    uint32_t          Pad1;            /* 0x34 */
    void             *LoadOptions;     /* 0x38 */
    void             *ImageBase;       /* 0x40 */
    uint64_t          ImageSize;       /* 0x48 */
    uint32_t          ImageCodeType;   /* 0x50 */
    uint32_t          ImageDataType;   /* 0x54 */
    void             *Unload;          /* 0x58 */
} EFI_LOADED_IMAGE_PROTOCOL;

typedef struct EFI_FILE_PROTOCOL EFI_FILE_PROTOCOL;
struct EFI_FILE_PROTOCOL {
    uint64_t Revision;
    EFI_STATUS (EFIAPI *Open)(EFI_FILE_PROTOCOL *This, EFI_FILE_PROTOCOL **NewHandle,
                              const CHAR16 *FileName, uint64_t OpenMode, uint64_t Attributes);
    EFI_STATUS (EFIAPI *Close)(EFI_FILE_PROTOCOL *This);
    void *Delete;
    EFI_STATUS (EFIAPI *Read)(EFI_FILE_PROTOCOL *This, UINTN *BufferSize, void *Buffer);
    void *Write;
    void *GetPosition;
    void *SetPosition;
    EFI_STATUS (EFIAPI *GetInfo)(EFI_FILE_PROTOCOL *This, const EFI_GUID *InformationType,
                                 UINTN *BufferSize, void *Buffer);
    void *SetInfo;
    void *Flush;
};

typedef struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;
struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
    uint64_t Revision;
    EFI_STATUS (EFIAPI *OpenVolume)(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *This, EFI_FILE_PROTOCOL **Root);
};

typedef struct {
    uint64_t Size;
    uint64_t FileSize;
    uint64_t PhysicalSize;
    EFI_TIME CreateTime;
    EFI_TIME LastAccessTime;
    EFI_TIME ModificationTime;
    uint64_t Attribute;
    CHAR16   FileName[1];
} EFI_FILE_INFO;

typedef enum {
    PixelRedGreenBlueReserved8BitPerColor = 0,
    PixelBlueGreenRedReserved8BitPerColor = 1,
    PixelBitMask                          = 2,
    PixelBltOnly                          = 3,
} EFI_GRAPHICS_PIXEL_FORMAT;

typedef struct {
    uint32_t RedMask;
    uint32_t GreenMask;
    uint32_t BlueMask;
    uint32_t ReservedMask;
} EFI_PIXEL_BITMASK;

typedef struct {
    uint32_t          Version;
    uint32_t          HorizontalResolution;
    uint32_t          VerticalResolution;
    uint32_t          PixelFormat;
    EFI_PIXEL_BITMASK PixelInformation;
    uint32_t          PixelsPerScanLine;
} EFI_GRAPHICS_OUTPUT_MODE_INFORMATION;

typedef struct {
    uint32_t                              MaxMode;
    uint32_t                              Mode;
    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info;
    UINTN                                 SizeOfInfo;
    EFI_PHYSICAL_ADDRESS                  FrameBufferBase;
    UINTN                                 FrameBufferSize;
} EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE;

typedef struct EFI_GRAPHICS_OUTPUT_PROTOCOL EFI_GRAPHICS_OUTPUT_PROTOCOL;
struct EFI_GRAPHICS_OUTPUT_PROTOCOL {
    EFI_STATUS (EFIAPI *QueryMode)(EFI_GRAPHICS_OUTPUT_PROTOCOL *This, uint32_t ModeNumber,
                                   UINTN *SizeOfInfo, EFI_GRAPHICS_OUTPUT_MODE_INFORMATION **Info);
    EFI_STATUS (EFIAPI *SetMode)(EFI_GRAPHICS_OUTPUT_PROTOCOL *This, uint32_t ModeNumber);
    void                              *Blt;
    EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE *Mode;
};

typedef struct EFI_TCG2_PROTOCOL EFI_TCG2_PROTOCOL;
struct EFI_TCG2_PROTOCOL {
    void *GetCapability;
    void *GetEventLog;
    void *HashLogExtendEvent;
    EFI_STATUS (EFIAPI *SubmitCommand)(EFI_TCG2_PROTOCOL *This,
                                       uint32_t InputParameterBlockSize,
                                       uint8_t *InputParameterBlock,
                                       uint32_t OutputParameterBlockSize,
                                       uint8_t *OutputParameterBlock);
    void *GetActivePcrBanks;
    void *SetActivePcrBanks;
    void *GetResultOfSetActivePcrBanks;
};

/* Compile-time ABI offset assertions */
_Static_assert(sizeof(EFI_TABLE_HEADER) == 0x18, "EFI_TABLE_HEADER size mismatch");
_Static_assert(sizeof(EFI_CONFIGURATION_TABLE) == 0x18, "EFI_CONFIGURATION_TABLE size mismatch");
_Static_assert(sizeof(EFI_SYSTEM_TABLE) == 0x78, "EFI_SYSTEM_TABLE size mismatch");
_Static_assert(offsetof(EFI_SYSTEM_TABLE, ConOut) == 0x40, "EFI_SYSTEM_TABLE.ConOut offset mismatch");
_Static_assert(offsetof(EFI_SYSTEM_TABLE, BootServices) == 0x60, "EFI_SYSTEM_TABLE.BootServices offset mismatch");
_Static_assert(offsetof(EFI_SYSTEM_TABLE, NumberOfTableEntries) == 0x68, "EFI_SYSTEM_TABLE.NumberOfTableEntries offset mismatch");
_Static_assert(offsetof(EFI_SYSTEM_TABLE, ConfigurationTable) == 0x70, "EFI_SYSTEM_TABLE.ConfigurationTable offset mismatch");
_Static_assert(sizeof(EFI_BOOT_SERVICES) == 0x178, "EFI_BOOT_SERVICES size mismatch");
_Static_assert(offsetof(EFI_BOOT_SERVICES, AllocatePages) == 0x028, "EFI_BOOT_SERVICES.AllocatePages offset mismatch");
_Static_assert(offsetof(EFI_BOOT_SERVICES, GetMemoryMap) == 0x038, "EFI_BOOT_SERVICES.GetMemoryMap offset mismatch");
_Static_assert(offsetof(EFI_BOOT_SERVICES, HandleProtocol) == 0x098, "EFI_BOOT_SERVICES.HandleProtocol offset mismatch");
_Static_assert(offsetof(EFI_BOOT_SERVICES, Reserved) == 0x0A0, "EFI_BOOT_SERVICES.Reserved offset mismatch");
_Static_assert(offsetof(EFI_BOOT_SERVICES, ExitBootServices) == 0x0E8, "EFI_BOOT_SERVICES.ExitBootServices offset mismatch");
_Static_assert(offsetof(EFI_BOOT_SERVICES, Stall) == 0x0F8, "EFI_BOOT_SERVICES.Stall offset mismatch");
_Static_assert(offsetof(EFI_BOOT_SERVICES, SetWatchdogTimer) == 0x100, "EFI_BOOT_SERVICES.SetWatchdogTimer offset mismatch");
_Static_assert(offsetof(EFI_BOOT_SERVICES, LocateProtocol) == 0x140, "EFI_BOOT_SERVICES.LocateProtocol offset mismatch");
_Static_assert(offsetof(EFI_RUNTIME_SERVICES, ResetSystem) == 0x68, "EFI_RUNTIME_SERVICES.ResetSystem offset mismatch");
_Static_assert(offsetof(EFI_SIMPLE_TEXT_INPUT_PROTOCOL, ReadKeyStroke) == 0x08, "EFI_SIMPLE_TEXT_INPUT_PROTOCOL.ReadKeyStroke offset mismatch");
_Static_assert(offsetof(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL, SetAttribute) == 0x28, "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL.SetAttribute offset mismatch");
_Static_assert(offsetof(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL, ClearScreen) == 0x30, "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL.ClearScreen offset mismatch");
_Static_assert(offsetof(EFI_GRAPHICS_OUTPUT_PROTOCOL, Mode) == 0x18, "EFI_GRAPHICS_OUTPUT_PROTOCOL.Mode offset mismatch");
_Static_assert(offsetof(EFI_TCG2_PROTOCOL, SubmitCommand) == 0x18, "EFI_TCG2_PROTOCOL.SubmitCommand offset mismatch");
_Static_assert(offsetof(EFI_LOADED_IMAGE_PROTOCOL, DeviceHandle) == 0x18, "EFI_LOADED_IMAGE_PROTOCOL.DeviceHandle offset mismatch");
_Static_assert(sizeof(EFI_MEMORY_DESCRIPTOR) == 0x28, "EFI_MEMORY_DESCRIPTOR size mismatch");
