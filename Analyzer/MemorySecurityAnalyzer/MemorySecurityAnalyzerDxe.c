/** @file
  Memory Security Analyzer DXE driver.
  Inspects the UEFI Memory Map, GCD Memory Space Map, Memory Attributes Table,
  and architectural memory protection registers at ReadyToBoot.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <PiDxe.h>
#include <Guid/EventGroup.h>
#include <Guid/MemoryAttributesTable.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DxeServicesTableLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiLib.h>
#include "MemorySecurityAnalyzerCommon.h"

/**
  Convert an EFI_MEMORY_TYPE value into a short ASCII string.

  @param[in] Type  UEFI memory type.

  @return Pointer to a constant ASCII string.
**/
STATIC
CONST CHAR8 *
GetEfiMemoryTypeString (
  IN UINT32  Type
  )
{
  switch (Type) {
    case EfiReservedMemoryType:
      return "Reserved";
    case EfiLoaderCode:
      return "LoaderCode";
    case EfiLoaderData:
      return "LoaderData";
    case EfiBootServicesCode:
      return "BS_Code";
    case EfiBootServicesData:
      return "BS_Data";
    case EfiRuntimeServicesCode:
      return "RT_Code";
    case EfiRuntimeServicesData:
      return "RT_Data";
    case EfiConventionalMemory:
      return "Conventional";
    case EfiUnusableMemory:
      return "Unusable";
    case EfiACPIReclaimMemory:
      return "ACPI_Reclaim";
    case EfiACPIMemoryNVS:
      return "ACPI_NVS";
    case EfiMemoryMappedIO:
      return "MMIO";
    case EfiMemoryMappedIOPortSpace:
      return "MMIO_Port";
    case EfiPalCode:
      return "PalCode";
    case EfiPersistentMemory:
      return "Persistent";
    default:
      return "Other";
  }
}

/**
  Inspect the UEFI Memory Map and summarize pages and protection attributes.
**/
STATIC
VOID
AnalyzeUefiMemoryMap (
  VOID
  )
{
  EFI_STATUS             Status;
  UINTN                  MemoryMapSize;
  EFI_MEMORY_DESCRIPTOR  *MemoryMap;
  EFI_MEMORY_DESCRIPTOR  *Desc;
  UINTN                  MapKey;
  UINTN                  DescriptorSize;
  UINT32                 DescriptorVersion;
  UINTN                  EntryCount;
  UINTN                  Index;
  UINT64                 PagesByType[EfiMaxMemoryType];
  UINT32                 RoCount;
  UINT32                 XpCount;
  UINT32                 RpCount;

  MemoryMapSize = 0;
  MemoryMap     = NULL;

  Status = gBS->GetMemoryMap (
                  &MemoryMapSize,
                  MemoryMap,
                  &MapKey,
                  &DescriptorSize,
                  &DescriptorVersion
                  );
  if (Status != EFI_BUFFER_TOO_SMALL) {
    return;
  }

  MemoryMapSize += EFI_PAGE_SIZE;
  MemoryMap      = AllocatePool (MemoryMapSize);
  if (MemoryMap == NULL) {
    return;
  }

  Status = gBS->GetMemoryMap (
                  &MemoryMapSize,
                  MemoryMap,
                  &MapKey,
                  &DescriptorSize,
                  &DescriptorVersion
                  );
  if (EFI_ERROR (Status)) {
    FreePool (MemoryMap);
    return;
  }

  ZeroMem (PagesByType, sizeof (PagesByType));
  EntryCount = MemoryMapSize / DescriptorSize;
  RoCount    = 0;
  XpCount    = 0;
  RpCount    = 0;

  for (Index = 0; Index < EntryCount; Index++) {
    Desc = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)MemoryMap + (Index * DescriptorSize));
    if (Desc->Type < EfiMaxMemoryType) {
      PagesByType[Desc->Type] += Desc->NumberOfPages;
    }

    if ((Desc->Attribute & EFI_MEMORY_RO) != 0) {
      RoCount++;
    }
    if ((Desc->Attribute & EFI_MEMORY_XP) != 0) {
      XpCount++;
    }
    if ((Desc->Attribute & EFI_MEMORY_RP) != 0) {
      RpCount++;
    }

    if ((Desc->Type == EfiRuntimeServicesCode) ||
        (Desc->Type == EfiRuntimeServicesData) ||
        (Desc->Type == EfiACPIReclaimMemory) ||
        (Desc->Type == EfiACPIMemoryNVS))
    {
      DEBUG ((
        DEBUG_INFO,
        "Memory DXE Region Type=%a PhysStart=0x%016lx Pages=%lu Attr=0x%016lx RO=%u XP=%u RP=%u RT=%u\n",
        GetEfiMemoryTypeString (Desc->Type),
        Desc->PhysicalStart,
        Desc->NumberOfPages,
        Desc->Attribute,
        ((Desc->Attribute & EFI_MEMORY_RO) != 0) ? 1 : 0,
        ((Desc->Attribute & EFI_MEMORY_XP) != 0) ? 1 : 0,
        ((Desc->Attribute & EFI_MEMORY_RP) != 0) ? 1 : 0,
        ((Desc->Attribute & EFI_MEMORY_RUNTIME) != 0) ? 1 : 0
        ));
    }
  }

  DEBUG ((
    DEBUG_INFO,
    "Memory DXE MapSummary Descriptors=%u RO=%u XP=%u RP=%u ConventionalPages=%lu RtCodePages=%lu RtDataPages=%lu AcpiNvsPages=%lu\n",
    (UINT32)EntryCount,
    RoCount,
    XpCount,
    RpCount,
    PagesByType[EfiConventionalMemory],
    PagesByType[EfiRuntimeServicesCode],
    PagesByType[EfiRuntimeServicesData],
    PagesByType[EfiACPIMemoryNVS]
    ));

  FreePool (MemoryMap);
}

/**
  Inspect the DXE GCD Memory Space Map for physical memory and MMIO ranges.
**/
STATIC
VOID
AnalyzeGcdMemorySpace (
  VOID
  )
{
  EFI_STATUS                       Status;
  UINTN                            NumberOfDescriptors;
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR  *MemorySpaceMap;
  UINTN                            Index;

  if (gDS == NULL) {
    return;
  }

  NumberOfDescriptors = 0;
  MemorySpaceMap      = NULL;

  Status = gDS->GetMemorySpaceMap (&NumberOfDescriptors, &MemorySpaceMap);
  if (EFI_ERROR (Status) || (MemorySpaceMap == NULL)) {
    return;
  }

  DEBUG ((DEBUG_INFO, "Memory DXE GCD Descriptors=%u\n", (UINT32)NumberOfDescriptors));

  for (Index = 0; Index < NumberOfDescriptors; Index++) {
    if (MemorySpaceMap[Index].GcdMemoryType != EfiGcdMemoryTypeNonExistent) {
      DEBUG ((
        DEBUG_INFO,
        "Memory DXE GCD %u Type=%u Base=0x%016lx Len=0x%016lx Cap=0x%016lx Attr=0x%016lx\n",
        (UINT32)Index,
        (UINT32)MemorySpaceMap[Index].GcdMemoryType,
        MemorySpaceMap[Index].BaseAddress,
        MemorySpaceMap[Index].Length,
        MemorySpaceMap[Index].Capabilities,
        MemorySpaceMap[Index].Attributes
        ));
    }
  }

  FreePool (MemorySpaceMap);
}

/**
  Inspect the EFI Memory Attributes Table if published in the System Table.
**/
STATIC
VOID
AnalyzeMemoryAttributesTable (
  VOID
  )
{
  EFI_STATUS                   Status;
  EFI_MEMORY_ATTRIBUTES_TABLE  *Mat;
  EFI_MEMORY_DESCRIPTOR        *Desc;
  UINTN                        Index;
  UINT32                       RoEntries;
  UINT32                       XpEntries;
  UINT32                       RpEntries;

  Mat    = NULL;
  Status = EfiGetSystemConfigurationTable (&gEfiMemoryAttributesTableGuid, (VOID **)&Mat);
  if (EFI_ERROR (Status) || (Mat == NULL)) {
    DEBUG ((DEBUG_INFO, "Memory DXE MemoryAttributesTable Present=No\n"));
    return;
  }

  RoEntries = 0;
  XpEntries = 0;
  RpEntries = 0;

  for (Index = 0; Index < Mat->NumberOfEntries; Index++) {
    Desc = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)(Mat + 1) + (Index * Mat->DescriptorSize));
    if ((Desc->Attribute & EFI_MEMORY_RO) != 0) {
      RoEntries++;
    }
    if ((Desc->Attribute & EFI_MEMORY_XP) != 0) {
      XpEntries++;
    }
    if ((Desc->Attribute & EFI_MEMORY_RP) != 0) {
      RpEntries++;
    }
  }

  DEBUG ((
    DEBUG_INFO,
    "Memory DXE MemoryAttributesTable Version=0x%x Flags=0x%x Entries=%u RO=%u XP=%u RP=%u\n",
    Mat->Version,
    Mat->Flags,
    Mat->NumberOfEntries,
    RoEntries,
    XpEntries,
    RpEntries
    ));
}

/**
  ReadyToBoot callback that performs DXE memory security analysis.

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
  AnalyzeMemoryProtectionRegisters ("DXE");
  AnalyzeUefiMemoryMap ();
  AnalyzeGcdMemorySpace ();
  AnalyzeMemoryAttributesTable ();
  gBS->CloseEvent (Event);
}

/**
  Entry point for the Memory Security Analyzer DXE driver.

  @param[in] ImageHandle  The firmware allocated handle for the EFI image.
  @param[in] SystemTable  A pointer to the EFI System Table.

  @retval EFI_SUCCESS     Notification event registered successfully.
**/
EFI_STATUS
EFIAPI
MemorySecurityAnalyzerDxeEntry (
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
