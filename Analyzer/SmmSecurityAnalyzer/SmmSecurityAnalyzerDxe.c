/** @file
  SMM Security Analyzer DXE driver.
  Inspects SMRAM descriptors via EFI_SMM_ACCESS2_PROTOCOL and HOBs, checks
  SMRAM lock/open state, TSEG/SMRAMC host bridge registers (when applicable),
  SMM Control2, and SMRR MSRs from DXE at ReadyToBoot.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <PiDxe.h>
#include <Guid/EventGroup.h>
#include <Guid/SmramMemoryReserve.h>
#include <Protocol/SmmAccess2.h>
#include <Protocol/SmmControl2.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/HobLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PciLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>

#define MSR_IA32_MTRRCAP        0x000000FEU
#define MSR_IA32_SMRR_PHYSBASE  0x000001F2U
#define MSR_IA32_SMRR_PHYSMASK  0x000001F3U

#define Q35_MCH_VENDOR_ID       0x8086U
#define Q35_MCH_DEVICE_ID       0x29C0U
#define Q35_SMRAMC_OFFSET       0x9DU
#define Q35_ESMRAMC_OFFSET      0x9EU
#define Q35_TSEGMB_OFFSET       0xACU

/**
  Inspect EFI_SMM_ACCESS2_PROTOCOL capabilities, lock state, open state,
  and all SMRAM descriptors.
**/
STATIC
VOID
AnalyzeSmmAccess2 (
  VOID
  )
{
  EFI_STATUS                Status;
  EFI_SMM_ACCESS2_PROTOCOL  *SmmAccess;
  UINTN                     SmramMapSize;
  EFI_SMRAM_DESCRIPTOR      *SmramMap;
  UINTN                     DescriptorCount;
  UINTN                     Index;
  UINT64                    TotalSmramSize;
  UINT64                    TsegStart;
  UINT64                    TsegSize;

  Status = gBS->LocateProtocol (&gEfiSmmAccess2ProtocolGuid, NULL, (VOID **)&SmmAccess);
  if (EFI_ERROR (Status) || (SmmAccess == NULL)) {
    DEBUG ((DEBUG_INFO, "SMM DXE SmmAccess2Protocol Present=No\n"));
    return;
  }

  DEBUG ((
    DEBUG_INFO,
    "SMM DXE SmmAccess2 LockState=%u OpenState=%u\n",
    SmmAccess->LockState ? 1 : 0,
    SmmAccess->OpenState ? 1 : 0
    ));

  SmramMapSize = 0;
  SmramMap     = NULL;
  Status       = SmmAccess->GetCapabilities (SmmAccess, &SmramMapSize, SmramMap);
  if ((Status != EFI_BUFFER_TOO_SMALL) || (SmramMapSize == 0)) {
    return;
  }

  SmramMap = AllocatePool (SmramMapSize);
  if (SmramMap == NULL) {
    return;
  }

  Status = SmmAccess->GetCapabilities (SmmAccess, &SmramMapSize, SmramMap);
  if (EFI_ERROR (Status)) {
    FreePool (SmramMap);
    return;
  }

  DescriptorCount = SmramMapSize / sizeof (EFI_SMRAM_DESCRIPTOR);
  TotalSmramSize  = 0;
  TsegStart       = 0;
  TsegSize        = 0;

  for (Index = 0; Index < DescriptorCount; Index++) {
    TotalSmramSize += SmramMap[Index].PhysicalSize;
    if ((SmramMap[Index].PhysicalStart >= SIZE_1MB) && (SmramMap[Index].PhysicalSize > TsegSize)) {
      TsegStart = SmramMap[Index].PhysicalStart;
      TsegSize  = SmramMap[Index].PhysicalSize;
    }

    DEBUG ((
      DEBUG_INFO,
      "SMM DXE SMRAM %u PhysStart=0x%016lx CpuStart=0x%016lx Size=0x%016lx State=0x%016lx Open=%u Closed=%u Locked=%u Cacheable=%u Allocated=%u\n",
      (UINT32)Index,
      SmramMap[Index].PhysicalStart,
      SmramMap[Index].CpuStart,
      SmramMap[Index].PhysicalSize,
      SmramMap[Index].RegionState,
      ((SmramMap[Index].RegionState & EFI_SMRAM_OPEN) != 0) ? 1 : 0,
      ((SmramMap[Index].RegionState & EFI_SMRAM_CLOSED) != 0) ? 1 : 0,
      ((SmramMap[Index].RegionState & EFI_SMRAM_LOCKED) != 0) ? 1 : 0,
      ((SmramMap[Index].RegionState & EFI_CACHEABLE) != 0) ? 1 : 0,
      ((SmramMap[Index].RegionState & EFI_ALLOCATED) != 0) ? 1 : 0
      ));
  }

  DEBUG ((
    DEBUG_INFO,
    "SMM DXE SMRAM Summary Regions=%u TotalSize=0x%016lx TsegBase=0x%016lx TsegSize=0x%016lx\n",
    (UINT32)DescriptorCount,
    TotalSmramSize,
    TsegStart,
    TsegSize
    ));

  FreePool (SmramMap);
}

/**
  Inspect gEfiSmmSmramMemoryGuid HOB descriptors if published in PEI.
**/
STATIC
VOID
AnalyzeSmramHob (
  VOID
  )
{
  EFI_HOB_GUID_TYPE               *GuidHob;
  EFI_SMRAM_HOB_DESCRIPTOR_BLOCK  *SmramBlock;
  UINTN                           Index;

  GuidHob = GetFirstGuidHob (&gEfiSmmSmramMemoryGuid);
  if (GuidHob == NULL) {
    return;
  }

  SmramBlock = (EFI_SMRAM_HOB_DESCRIPTOR_BLOCK *)GET_GUID_HOB_DATA (GuidHob);
  for (Index = 0; Index < SmramBlock->NumberOfSmmReservedRegions; Index++) {
    DEBUG ((
      DEBUG_INFO,
      "SMM DXE HOB SMRAM %u PhysStart=0x%016lx CpuStart=0x%016lx Size=0x%016lx State=0x%016lx\n",
      (UINT32)Index,
      SmramBlock->Descriptor[Index].PhysicalStart,
      SmramBlock->Descriptor[Index].CpuStart,
      SmramBlock->Descriptor[Index].PhysicalSize,
      SmramBlock->Descriptor[Index].RegionState
      ));
  }
}

/**
  Inspect EFI_SMM_CONTROL2_PROTOCOL and host bridge SMRAM/TSEG registers
  when running on an Intel Q35 MCH.
**/
STATIC
VOID
AnalyzeSmmPlatformHardware (
  VOID
  )
{
  EFI_STATUS                 Status;
  EFI_SMM_CONTROL2_PROTOCOL  *SmmControl;
  UINT16                     VendorId;
  UINT16                     DeviceId;
  UINT8                      Smramc;
  UINT8                      Esmramc;
  UINT32                     TsegMb;
  UINT64                     MtrrCap;
  UINT64                     SmrrBase;
  UINT64                     SmrrMask;

  Status = gBS->LocateProtocol (&gEfiSmmControl2ProtocolGuid, NULL, (VOID **)&SmmControl);
  if (!EFI_ERROR (Status) && (SmmControl != NULL)) {
    DEBUG ((
      DEBUG_INFO,
      "SMM DXE SmmControl2 MinimumTriggerPeriod=%lu\n",
      (UINT64)SmmControl->MinimumTriggerPeriod
      ));
  }

  VendorId = PciRead16 (PCI_LIB_ADDRESS (0, 0, 0, 0x00));
  DeviceId = PciRead16 (PCI_LIB_ADDRESS (0, 0, 0, 0x02));
  if ((VendorId == Q35_MCH_VENDOR_ID) && (DeviceId == Q35_MCH_DEVICE_ID)) {
    Smramc  = PciRead8 (PCI_LIB_ADDRESS (0, 0, 0, Q35_SMRAMC_OFFSET));
    Esmramc = PciRead8 (PCI_LIB_ADDRESS (0, 0, 0, Q35_ESMRAMC_OFFSET));
    TsegMb  = PciRead32 (PCI_LIB_ADDRESS (0, 0, 0, Q35_TSEGMB_OFFSET));

    DEBUG ((
      DEBUG_INFO,
      "SMM DXE Q35 MCH SMRAMC=0x%02x (G_SMRAME=%u D_LCK=%u D_CLS=%u D_OPEN=%u) ESMRAMC=0x%02x (T_EN=%u TSEG_SZ=0x%x H_SMRAME=%u) TSEGMB=0x%08x\n",
      Smramc,
      ((Smramc & BIT3) != 0) ? 1 : 0,
      ((Smramc & BIT4) != 0) ? 1 : 0,
      ((Smramc & BIT5) != 0) ? 1 : 0,
      ((Smramc & BIT6) != 0) ? 1 : 0,
      Esmramc,
      ((Esmramc & BIT0) != 0) ? 1 : 0,
      (Esmramc >> 1) & 0x03U,
      ((Esmramc & BIT7) != 0) ? 1 : 0,
      TsegMb
      ));
  }

  MtrrCap = AsmReadMsr64 (MSR_IA32_MTRRCAP);
  if ((MtrrCap & BIT11) != 0) {
    SmrrBase = AsmReadMsr64 (MSR_IA32_SMRR_PHYSBASE);
    SmrrMask = AsmReadMsr64 (MSR_IA32_SMRR_PHYSMASK);
    DEBUG ((
      DEBUG_INFO,
      "SMM DXE SMRR PhysBase=0x%016lx PhysMask=0x%016lx Valid=%u\n",
      SmrrBase,
      SmrrMask,
      ((SmrrMask & BIT11) != 0) ? 1 : 0
      ));
  }
}

/**
  ReadyToBoot notification callback that performs DXE-side SMM analysis.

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
  AnalyzeSmmAccess2 ();
  AnalyzeSmramHob ();
  AnalyzeSmmPlatformHardware ();
  gBS->CloseEvent (Event);
}

/**
  Entry point for the SMM Security Analyzer DXE driver.

  @param[in] ImageHandle  The firmware allocated handle for the EFI image.
  @param[in] SystemTable  A pointer to the EFI System Table.

  @retval EFI_SUCCESS     Notification event registered successfully.
**/
EFI_STATUS
EFIAPI
SmmSecurityAnalyzerDxeEntry (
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
