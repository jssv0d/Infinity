/** @file
  ACPI Analyzer DXE driver.
  Locates RSDP/XSDT/RSDT, validates table headers and checksums, and inspects
  key platform ACPI tables (FADT, DSDT, MADT, MCFG, DMAR, TPM2).

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <PiDxe.h>
#include <Guid/Acpi.h>
#include <Guid/EventGroup.h>
#include <IndustryStandard/Acpi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiLib.h>

#define ACPI_RSDP_V1_LENGTH  20U

#pragma pack(1)

typedef struct {
  UINT64    BaseAddress;
  UINT16    PciSegmentGroupNumber;
  UINT8     StartBusNumber;
  UINT8     EndBusNumber;
  UINT32    Reserved;
} ACPI_MCFG_ALLOCATION_ENTRY;

typedef struct {
  EFI_ACPI_DESCRIPTION_HEADER    Header;
  UINT8                          Reserved[8];
} ACPI_MCFG_TABLE_HEADER;

typedef struct {
  EFI_ACPI_DESCRIPTION_HEADER    Header;
  UINT8                          HostAddressWidth;
  UINT8                          Flags;
  UINT8                          Reserved[10];
} ACPI_DMAR_TABLE_HEADER;

typedef struct {
  UINT16    Type;
  UINT16    Length;
} ACPI_DMAR_STRUCT_HEADER;

typedef struct {
  UINT16    Type;
  UINT16    Length;
  UINT8     Flags;
  UINT8     Reserved;
  UINT16    SegmentNumber;
  UINT64    RegisterBaseAddress;
} ACPI_DMAR_DRHD_HEADER;

typedef struct {
  EFI_ACPI_DESCRIPTION_HEADER    Header;
  UINT16                         PlatformClass;
  UINT16                         Reserved;
  UINT64                         AddressOfControlArea;
  UINT32                         StartMethod;
} ACPI_TPM2_TABLE_HEADER;

#pragma pack()

/**
  Extract a null-terminated ASCII string from a fixed-width ACPI field.

  @param[in]  Source       Source byte array.
  @param[in]  Length       Number of bytes to copy.
  @param[out] Destination  Caller-allocated buffer of size at least Length + 1.
**/
STATIC
VOID
CopyAcpiAsciiField (
  IN  CONST UINT8  *Source,
  IN  UINTN        Length,
  OUT CHAR8        *Destination
  )
{
  UINTN  Index;
  UINT8  Ch;

  for (Index = 0; Index < Length; Index++) {
    Ch = Source[Index];
    if ((Ch >= 0x20U) && (Ch <= 0x7EU)) {
      Destination[Index] = (CHAR8)Ch;
    } else {
      Destination[Index] = '.';
    }
  }
  Destination[Length] = '\0';
}

/**
  Verify an 8-bit ACPI table checksum.

  @param[in] Buffer  Pointer to the table bytes.
  @param[in] Length  Length of the table in bytes.

  @retval TRUE       Checksum sum modulo 256 equals 0.
  @retval FALSE      Checksum is invalid or Length is 0.
**/
STATIC
BOOLEAN
IsAcpiChecksumValid (
  IN CONST VOID  *Buffer,
  IN UINTN       Length
  )
{
  if ((Buffer == NULL) || (Length == 0)) {
    return FALSE;
  }

  return (CalculateSum8 ((CONST UINT8 *)Buffer, Length) == 0);
}

/**
  Log common ACPI SDT header fields and checksum status.

  @param[in] Header  Pointer to the ACPI table header.
**/
STATIC
VOID
LogAcpiHeaderSummary (
  IN CONST EFI_ACPI_DESCRIPTION_HEADER  *Header
  )
{
  CHAR8    Signature[5];
  CHAR8    OemId[7];
  CHAR8    OemTableId[9];
  CHAR8    CreatorId[5];
  BOOLEAN  ChecksumOk;

  CopyAcpiAsciiField ((CONST UINT8 *)&Header->Signature, 4, Signature);
  CopyAcpiAsciiField (Header->OemId, 6, OemId);
  CopyAcpiAsciiField ((CONST UINT8 *)&Header->OemTableId, 8, OemTableId);
  CopyAcpiAsciiField ((CONST UINT8 *)&Header->CreatorId, 4, CreatorId);
  ChecksumOk = IsAcpiChecksumValid (Header, Header->Length);

  DEBUG ((
    DEBUG_INFO,
    "ACPI Table=%a Addr=0x%016lx Len=%u Rev=%u OemId=%a OemTableId=%a OemRev=0x%08x Creator=%a Checksum=%a\n",
    Signature,
    (UINT64)(UINTN)Header,
    Header->Length,
    Header->Revision,
    OemId,
    OemTableId,
    Header->OemRevision,
    CreatorId,
    ChecksumOk ? "Valid" : "Invalid"
    ));
}

/**
  Inspect FADT (FACP) fields, boot architecture flags, security flags,
  and referenced DSDT/FACS tables.

  @param[in] Header  Pointer to the FADT header.
**/
STATIC
VOID
AnalyzeFadtTable (
  IN CONST EFI_ACPI_DESCRIPTION_HEADER  *Header
  )
{
  CONST EFI_ACPI_6_0_FIXED_ACPI_DESCRIPTION_TABLE  *Fadt;
  UINT64                                           DsdtAddr;
  UINT64                                           FacsAddr;
  CONST EFI_ACPI_DESCRIPTION_HEADER                *DsdtHeader;

  if (Header->Length < sizeof (EFI_ACPI_2_0_FIXED_ACPI_DESCRIPTION_TABLE)) {
    return;
  }

  Fadt = (CONST EFI_ACPI_6_0_FIXED_ACPI_DESCRIPTION_TABLE *)Header;

  DsdtAddr = (Fadt->XDsdt != 0) ? Fadt->XDsdt : (UINT64)Fadt->Dsdt;
  FacsAddr = (Fadt->XFirmwareCtrl != 0) ? Fadt->XFirmwareCtrl : (UINT64)Fadt->FirmwareCtrl;

  DEBUG ((
    DEBUG_INFO,
    "ACPI FADT SmiCmd=0x%08x AcpiEnable=0x%02x AcpiDisable=0x%02x SciInt=%u Flags=0x%08x BootArch=0x%04x HwReduced=%u LowPowerS0=%u\n",
    Fadt->SmiCmd,
    Fadt->AcpiEnable,
    Fadt->AcpiDisable,
    Fadt->SciInt,
    Fadt->Flags,
    Fadt->IaPcBootArch,
    ((Fadt->Flags & EFI_ACPI_6_0_HW_REDUCED_ACPI) != 0) ? 1 : 0,
    ((Fadt->Flags & EFI_ACPI_6_0_LOW_POWER_S0_IDLE_CAPABLE) != 0) ? 1 : 0
    ));

  DEBUG ((
    DEBUG_INFO,
    "ACPI FADT FACS=0x%016lx DSDT=0x%016lx Pm1aEvt=0x%08x Pm1aCnt=0x%08x PmTmr=0x%08x\n",
    FacsAddr,
    DsdtAddr,
    Fadt->Pm1aEvtBlk,
    Fadt->Pm1aCntBlk,
    Fadt->PmTmrBlk
    ));

  if (DsdtAddr != 0) {
    DsdtHeader = (CONST EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)DsdtAddr;
    if (DsdtHeader->Length >= sizeof (EFI_ACPI_DESCRIPTION_HEADER)) {
      LogAcpiHeaderSummary (DsdtHeader);
    }
  }
}

/**
  Inspect MADT (APIC) interrupt controller structures.

  @param[in] Header  Pointer to the MADT header.
**/
STATIC
VOID
AnalyzeMadtTable (
  IN CONST EFI_ACPI_DESCRIPTION_HEADER  *Header
  )
{
  CONST EFI_ACPI_6_0_MULTIPLE_APIC_DESCRIPTION_TABLE_HEADER  *Madt;
  CONST UINT8                                                *Ptr;
  CONST UINT8                                                *End;
  UINT8                                                      EntryType;
  UINT8                                                      EntryLen;
  UINT32                                                     LocalApicCount;
  UINT32                                                     IoApicCount;
  UINT32                                                     IsoCount;
  UINT32                                                     X2ApicCount;

  if (Header->Length < sizeof (EFI_ACPI_6_0_MULTIPLE_APIC_DESCRIPTION_TABLE_HEADER)) {
    return;
  }

  Madt           = (CONST EFI_ACPI_6_0_MULTIPLE_APIC_DESCRIPTION_TABLE_HEADER *)Header;
  Ptr            = (CONST UINT8 *)Header + sizeof (EFI_ACPI_6_0_MULTIPLE_APIC_DESCRIPTION_TABLE_HEADER);
  End            = (CONST UINT8 *)Header + Header->Length;
  LocalApicCount = 0;
  IoApicCount    = 0;
  IsoCount       = 0;
  X2ApicCount    = 0;

  while ((Ptr + 2) <= End) {
    EntryType = Ptr[0];
    EntryLen  = Ptr[1];
    if ((EntryLen < 2U) || ((Ptr + EntryLen) > End)) {
      break;
    }

    switch (EntryType) {
      case EFI_ACPI_6_0_PROCESSOR_LOCAL_APIC:
        LocalApicCount++;
        break;
      case EFI_ACPI_6_0_IO_APIC:
        IoApicCount++;
        break;
      case EFI_ACPI_6_0_INTERRUPT_SOURCE_OVERRIDE:
        IsoCount++;
        break;
      case EFI_ACPI_6_0_PROCESSOR_LOCAL_X2APIC:
        X2ApicCount++;
        break;
      default:
        break;
    }

    Ptr += EntryLen;
  }

  DEBUG ((
    DEBUG_INFO,
    "ACPI MADT LocalApicAddr=0x%08x Flags=0x%08x PcatCompat=%u LocalApics=%u X2Apics=%u IoApics=%u ISOs=%u\n",
    Madt->LocalApicAddress,
    Madt->Flags,
    ((Madt->Flags & EFI_ACPI_6_0_PCAT_COMPAT) != 0) ? 1 : 0,
    LocalApicCount,
    X2ApicCount,
    IoApicCount,
    IsoCount
    ));
}

/**
  Inspect MCFG PCI Express memory-mapped configuration space allocations.

  @param[in] Header  Pointer to the MCFG header.
**/
STATIC
VOID
AnalyzeMcfgTable (
  IN CONST EFI_ACPI_DESCRIPTION_HEADER  *Header
  )
{
  CONST ACPI_MCFG_ALLOCATION_ENTRY  *Entries;
  UINTN                             EntryCount;
  UINTN                             Index;

  if (Header->Length <= sizeof (ACPI_MCFG_TABLE_HEADER)) {
    return;
  }

  Entries    = (CONST ACPI_MCFG_ALLOCATION_ENTRY *)((CONST UINT8 *)Header + sizeof (ACPI_MCFG_TABLE_HEADER));
  EntryCount = (Header->Length - sizeof (ACPI_MCFG_TABLE_HEADER)) / sizeof (ACPI_MCFG_ALLOCATION_ENTRY);

  for (Index = 0; Index < EntryCount; Index++) {
    DEBUG ((
      DEBUG_INFO,
      "ACPI MCFG Entry %u Base=0x%016lx Segment=0x%04x BusRange=%02x-%02x\n",
      (UINT32)Index,
      Entries[Index].BaseAddress,
      Entries[Index].PciSegmentGroupNumber,
      Entries[Index].StartBusNumber,
      Entries[Index].EndBusNumber
      ));
  }
}

/**
  Inspect DMAR (Intel VT-d DMA Remapping) table header and remapping units.

  @param[in] Header  Pointer to the DMAR header.
**/
STATIC
VOID
AnalyzeDmarTable (
  IN CONST EFI_ACPI_DESCRIPTION_HEADER  *Header
  )
{
  CONST ACPI_DMAR_TABLE_HEADER   *Dmar;
  CONST UINT8                    *Ptr;
  CONST UINT8                    *End;
  CONST ACPI_DMAR_STRUCT_HEADER  *StructHdr;
  CONST ACPI_DMAR_DRHD_HEADER    *Drhd;
  UINT32                         DrhdCount;
  UINT32                         RmrrCount;
  UINT32                         AtsrCount;

  if (Header->Length < sizeof (ACPI_DMAR_TABLE_HEADER)) {
    return;
  }

  Dmar      = (CONST ACPI_DMAR_TABLE_HEADER *)Header;
  Ptr       = (CONST UINT8 *)Header + sizeof (ACPI_DMAR_TABLE_HEADER);
  End       = (CONST UINT8 *)Header + Header->Length;
  DrhdCount = 0;
  RmrrCount = 0;
  AtsrCount = 0;

  DEBUG ((
    DEBUG_INFO,
    "ACPI DMAR HostAddressWidth=%u Flags=0x%02x IntrRemap=%u X2ApicOptOut=%u DmaCtrlOptIn=%u\n",
    Dmar->HostAddressWidth + 1U,
    Dmar->Flags,
    ((Dmar->Flags & BIT0) != 0) ? 1 : 0,
    ((Dmar->Flags & BIT1) != 0) ? 1 : 0,
    ((Dmar->Flags & BIT2) != 0) ? 1 : 0
    ));

  while ((Ptr + sizeof (ACPI_DMAR_STRUCT_HEADER)) <= End) {
    StructHdr = (CONST ACPI_DMAR_STRUCT_HEADER *)Ptr;
    if ((StructHdr->Length < sizeof (ACPI_DMAR_STRUCT_HEADER)) || ((Ptr + StructHdr->Length) > End)) {
      break;
    }

    if (StructHdr->Type == 0U) {
      if (StructHdr->Length >= sizeof (ACPI_DMAR_DRHD_HEADER)) {
        Drhd = (CONST ACPI_DMAR_DRHD_HEADER *)Ptr;
        DEBUG ((
          DEBUG_INFO,
          "ACPI DMAR DRHD %u Segment=0x%04x Flags=0x%02x RegisterBase=0x%016lx\n",
          DrhdCount,
          Drhd->SegmentNumber,
          Drhd->Flags,
          Drhd->RegisterBaseAddress
          ));
      }
      DrhdCount++;
    } else if (StructHdr->Type == 1U) {
      RmrrCount++;
    } else if (StructHdr->Type == 2U) {
      AtsrCount++;
    }

    Ptr += StructHdr->Length;
  }

  DEBUG ((
    DEBUG_INFO,
    "ACPI DMAR Summary DRHD=%u RMRR=%u ATSR=%u\n",
    DrhdCount,
    RmrrCount,
    AtsrCount
    ));
}

/**
  Inspect TPM2 ACPI table if present.

  @param[in] Header  Pointer to the TPM2 header.
**/
STATIC
VOID
AnalyzeTpm2Table (
  IN CONST EFI_ACPI_DESCRIPTION_HEADER  *Header
  )
{
  CONST ACPI_TPM2_TABLE_HEADER  *Tpm2;

  if (Header->Length < sizeof (ACPI_TPM2_TABLE_HEADER)) {
    return;
  }

  Tpm2 = (CONST ACPI_TPM2_TABLE_HEADER *)Header;
  DEBUG ((
    DEBUG_INFO,
    "ACPI TPM2 PlatformClass=%u ControlArea=0x%016lx StartMethod=%u\n",
    Tpm2->PlatformClass,
    Tpm2->AddressOfControlArea,
    Tpm2->StartMethod
    ));
}

/**
  Dispatch table-specific inspection for a single ACPI table.

  @param[in] Header  Pointer to the ACPI table header.
**/
STATIC
VOID
AnalyzeAcpiTable (
  IN CONST EFI_ACPI_DESCRIPTION_HEADER  *Header
  )
{
  if ((Header == NULL) || (Header->Length < sizeof (EFI_ACPI_DESCRIPTION_HEADER))) {
    return;
  }

  LogAcpiHeaderSummary (Header);

  switch (Header->Signature) {
    case EFI_ACPI_6_0_FIXED_ACPI_DESCRIPTION_TABLE_SIGNATURE:
      AnalyzeFadtTable (Header);
      break;
    case EFI_ACPI_6_0_MULTIPLE_APIC_DESCRIPTION_TABLE_SIGNATURE:
      AnalyzeMadtTable (Header);
      break;
    case EFI_ACPI_6_0_PCI_EXPRESS_MEMORY_MAPPED_CONFIGURATION_SPACE_BASE_ADDRESS_DESCRIPTION_TABLE_SIGNATURE:
      AnalyzeMcfgTable (Header);
      break;
    case EFI_ACPI_6_0_DMA_REMAPPING_TABLE_SIGNATURE:
      AnalyzeDmarTable (Header);
      break;
    case SIGNATURE_32 ('T', 'P', 'M', '2'):
      AnalyzeTpm2Table (Header);
      break;
    default:
      break;
  }
}

/**
  Locate RSDP and inspect XSDT/RSDT and all referenced ACPI tables.
**/
STATIC
VOID
AnalyzeAllAcpiTables (
  VOID
  )
{
  EFI_STATUS                                      Status;
  EFI_ACPI_6_0_ROOT_SYSTEM_DESCRIPTION_POINTER    *Rsdp;
  CHAR8                                           OemId[7];
  BOOLEAN                                         V1ChecksumOk;
  BOOLEAN                                         ExtChecksumOk;
  CONST EFI_ACPI_DESCRIPTION_HEADER               *Xsdt;
  CONST EFI_ACPI_DESCRIPTION_HEADER               *Rsdt;
  UINTN                                           EntryCount;
  UINTN                                           Index;
  UINT64                                          TableAddr64;
  UINT32                                          TableAddr32;

  Rsdp   = NULL;
  Status = EfiGetSystemConfigurationTable (&gEfiAcpi20TableGuid, (VOID **)&Rsdp);
  if (EFI_ERROR (Status) || (Rsdp == NULL)) {
    Status = EfiGetSystemConfigurationTable (&gEfiAcpi10TableGuid, (VOID **)&Rsdp);
  }

  if (EFI_ERROR (Status) || (Rsdp == NULL)) {
    DEBUG ((DEBUG_WARN, "ACPI RSDP not found in EFI System Configuration Table\n"));
    return;
  }

  if (Rsdp->Signature != EFI_ACPI_6_0_ROOT_SYSTEM_DESCRIPTION_POINTER_SIGNATURE) {
    DEBUG ((DEBUG_WARN, "ACPI RSDP invalid signature=0x%016lx\n", Rsdp->Signature));
    return;
  }

  CopyAcpiAsciiField (Rsdp->OemId, 6, OemId);
  V1ChecksumOk  = IsAcpiChecksumValid (Rsdp, ACPI_RSDP_V1_LENGTH);
  ExtChecksumOk = (Rsdp->Revision >= 2U) ? IsAcpiChecksumValid (Rsdp, Rsdp->Length) : TRUE;

  DEBUG ((
    DEBUG_INFO,
    "ACPI RSDP Addr=0x%016lx Rev=%u OemId=%a RSDT=0x%08x XSDT=0x%016lx V1Checksum=%a ExtChecksum=%a\n",
    (UINT64)(UINTN)Rsdp,
    Rsdp->Revision,
    OemId,
    Rsdp->RsdtAddress,
    Rsdp->XsdtAddress,
    V1ChecksumOk ? "Valid" : "Invalid",
    ExtChecksumOk ? "Valid" : "Invalid"
    ));

  if ((Rsdp->Revision >= 2U) && (Rsdp->XsdtAddress != 0)) {
    Xsdt = (CONST EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)Rsdp->XsdtAddress;
    LogAcpiHeaderSummary (Xsdt);
    if (Xsdt->Length > sizeof (EFI_ACPI_DESCRIPTION_HEADER)) {
      EntryCount = (Xsdt->Length - sizeof (EFI_ACPI_DESCRIPTION_HEADER)) / sizeof (UINT64);
      for (Index = 0; Index < EntryCount; Index++) {
        CopyMem (
          &TableAddr64,
          (CONST UINT8 *)Xsdt + sizeof (EFI_ACPI_DESCRIPTION_HEADER) + (Index * sizeof (UINT64)),
          sizeof (UINT64)
          );
        if (TableAddr64 != 0) {
          AnalyzeAcpiTable ((CONST EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)TableAddr64);
        }
      }
    }
  } else if (Rsdp->RsdtAddress != 0) {
    Rsdt = (CONST EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)Rsdp->RsdtAddress;
    LogAcpiHeaderSummary (Rsdt);
    if (Rsdt->Length > sizeof (EFI_ACPI_DESCRIPTION_HEADER)) {
      EntryCount = (Rsdt->Length - sizeof (EFI_ACPI_DESCRIPTION_HEADER)) / sizeof (UINT32);
      for (Index = 0; Index < EntryCount; Index++) {
        CopyMem (
          &TableAddr32,
          (CONST UINT8 *)Rsdt + sizeof (EFI_ACPI_DESCRIPTION_HEADER) + (Index * sizeof (UINT32)),
          sizeof (UINT32)
          );
        if (TableAddr32 != 0) {
          AnalyzeAcpiTable ((CONST EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)TableAddr32);
        }
      }
    }
  }
}

/**
  ReadyToBoot notification callback that performs ACPI table inspection.

  @param[in] Event    Event whose notification function is being invoked.
  @param[in] Context  Pointer to the notification function's context.
**/
STATIC
VOID
EFIAPI
OnReadyToBoot (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  AnalyzeAllAcpiTables ();
  gBS->CloseEvent (Event);
}

/**
  Entry point for the ACPI Analyzer DXE driver.

  @param[in] ImageHandle  The firmware allocated handle for the EFI image.
  @param[in] SystemTable  A pointer to the EFI System Table.

  @retval EFI_SUCCESS     Notification event registered successfully.
**/
EFI_STATUS
EFIAPI
AcpiAnalyzerDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  EFI_EVENT   ReadyToBootEvent;

  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  OnReadyToBoot,
                  NULL,
                  &gEfiEventReadyToBootGuid,
                  &ReadyToBootEvent
                  );

  return Status;
}
