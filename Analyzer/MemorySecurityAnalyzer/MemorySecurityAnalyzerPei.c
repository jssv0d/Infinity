/** @file
  Memory Security Analyzer PEIM.
  Inspects PEI HOBs (PHIT, Resource Descriptors, Memory Allocations, SMRAM HOBs)
  and architectural memory protection registers.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <PiPei.h>
#include <Guid/SmramMemoryReserve.h>
#include <Library/BaseMemoryLib.h>
#include <Library/HobLib.h>
#include <Library/PeimEntryPoint.h>
#include "MemorySecurityAnalyzerCommon.h"

/**
  Convert an EFI_RESOURCE_TYPE value into a short ASCII string.

  @param[in] ResourceType  Resource descriptor type.

  @return Pointer to a constant ASCII string.
**/
STATIC
CONST CHAR8 *
GetResourceTypeString (
  IN EFI_RESOURCE_TYPE  ResourceType
  )
{
  switch (ResourceType) {
    case EFI_RESOURCE_SYSTEM_MEMORY:
      return "SystemMemory";
    case EFI_RESOURCE_MEMORY_MAPPED_IO:
      return "MMIO";
    case EFI_RESOURCE_IO:
      return "IO";
    case EFI_RESOURCE_FIRMWARE_DEVICE:
      return "FirmwareDevice";
    case EFI_RESOURCE_MEMORY_MAPPED_IO_PORT:
      return "MmioPort";
    case EFI_RESOURCE_MEMORY_RESERVED:
      return "Reserved";
    case EFI_RESOURCE_IO_RESERVED:
      return "IoReserved";
    default:
      return "Other";
  }
}

/**
  Walk the PEI HOB list and log physical memory ranges, attributes, and
  reserved/SMRAM regions.
**/
STATIC
VOID
AnalyzePeiMemoryHobs (
  VOID
  )
{
  EFI_PEI_HOB_POINTERS          Hob;
  EFI_HOB_HANDOFF_INFO_TABLE    *Phit;
  EFI_HOB_RESOURCE_DESCRIPTOR   *Res;
  EFI_HOB_MEMORY_ALLOCATION     *Alloc;
  EFI_SMRAM_HOB_DESCRIPTOR_BLOCK *SmramBlock;
  UINTN                         Index;
  UINT32                        ResourceCount;
  UINT32                        AllocCount;

  Hob.Raw = GetHobList ();
  if (Hob.Raw == NULL) {
    return;
  }

  ResourceCount = 0;
  AllocCount    = 0;

  while (!END_OF_HOB_LIST (Hob)) {
    if (Hob.Header->HobType == EFI_HOB_TYPE_HANDOFF) {
      Phit = Hob.HandoffInformationTable;
      DEBUG ((
        DEBUG_INFO,
        "Memory PEI PHIT BootMode=0x%x MemBottom=0x%016lx MemTop=0x%016lx FreeBottom=0x%016lx FreeTop=0x%016lx\n",
        Phit->BootMode,
        Phit->EfiMemoryBottom,
        Phit->EfiMemoryTop,
        Phit->EfiFreeMemoryBottom,
        Phit->EfiFreeMemoryTop
        ));
    } else if (Hob.Header->HobType == EFI_HOB_TYPE_RESOURCE_DESCRIPTOR) {
      Res = Hob.ResourceDescriptor;
      DEBUG ((
        DEBUG_INFO,
        "Memory PEI Resource %u Type=%a Base=0x%016lx Len=0x%016lx Attr=0x%08x\n",
        ResourceCount,
        GetResourceTypeString (Res->ResourceType),
        Res->PhysicalStart,
        Res->ResourceLength,
        Res->ResourceAttribute
        ));
      ResourceCount++;
    } else if (Hob.Header->HobType == EFI_HOB_TYPE_MEMORY_ALLOCATION) {
      Alloc = Hob.MemoryAllocation;
      AllocCount++;
      if ((Alloc->AllocDescriptor.MemoryType == EfiRuntimeServicesCode) ||
          (Alloc->AllocDescriptor.MemoryType == EfiRuntimeServicesData) ||
          (Alloc->AllocDescriptor.MemoryType == EfiReservedMemoryType) ||
          (Alloc->AllocDescriptor.MemoryType == EfiACPIReclaimMemory) ||
          (Alloc->AllocDescriptor.MemoryType == EfiACPIMemoryNVS))
      {
        DEBUG ((
          DEBUG_INFO,
          "Memory PEI ReservedAlloc Type=%u Base=0x%016lx Len=0x%016lx\n",
          (UINT32)Alloc->AllocDescriptor.MemoryType,
          Alloc->AllocDescriptor.MemoryBaseAddress,
          Alloc->AllocDescriptor.MemoryLength
          ));
      }
    } else if (Hob.Header->HobType == EFI_HOB_TYPE_GUID_EXTENSION) {
      if (CompareGuid (&Hob.Guid->Name, &gEfiSmmSmramMemoryGuid)) {
        SmramBlock = (EFI_SMRAM_HOB_DESCRIPTOR_BLOCK *)GET_GUID_HOB_DATA (Hob);
        for (Index = 0; Index < SmramBlock->NumberOfSmmReservedRegions; Index++) {
          DEBUG ((
            DEBUG_INFO,
            "Memory PEI SMRAM %u PhysStart=0x%016lx CpuStart=0x%016lx Size=0x%016lx State=0x%016lx\n",
            (UINT32)Index,
            SmramBlock->Descriptor[Index].PhysicalStart,
            SmramBlock->Descriptor[Index].CpuStart,
            SmramBlock->Descriptor[Index].PhysicalSize,
            SmramBlock->Descriptor[Index].RegionState
            ));
        }
      }
    }

    Hob.Raw = GET_NEXT_HOB (Hob);
  }

  DEBUG ((
    DEBUG_INFO,
    "Memory PEI Summary ResourceDescriptors=%u MemoryAllocations=%u\n",
    ResourceCount,
    AllocCount
    ));
}

/**
  Entry point for the Memory Security Analyzer PEIM.

  @param[in] FileHandle   Handle of the file being invoked.
  @param[in] PeiServices  Pointer to the PEI Services table.

  @retval EFI_SUCCESS     Memory security analysis completed successfully.
**/
EFI_STATUS
EFIAPI
MemorySecurityAnalyzerPeiEntry (
  IN       EFI_PEI_FILE_HANDLE  FileHandle,
  IN CONST EFI_PEI_SERVICES     **PeiServices
  )
{
  AnalyzeMemoryProtectionRegisters ("PEI");
  AnalyzePeiMemoryHobs ();
  return EFI_SUCCESS;
}
