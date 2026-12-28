/** @file
  CPU Security Analyzer DXE driver entry point.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <PiDxe.h>
#include <Protocol/MpService.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include "CpuSecurityAnalyzerCommon.h"

/**
  Query MP Services protocol if available and log processor topology.
**/
STATIC
VOID
AnalyzeMpTopology (
  VOID
  )
{
  EFI_STATUS                Status;
  EFI_MP_SERVICES_PROTOCOL  *MpServices;
  UINTN                     NumberOfProcessors;
  UINTN                     NumberOfEnabledProcessors;
  UINTN                     BspIndex;

  Status = gBS->LocateProtocol (&gEfiMpServiceProtocolGuid, NULL, (VOID **)&MpServices);
  if (EFI_ERROR (Status)) {
    return;
  }

  Status = MpServices->GetNumberOfProcessors (
                         MpServices,
                         &NumberOfProcessors,
                         &NumberOfEnabledProcessors
                         );
  if (!EFI_ERROR (Status)) {
    Status = MpServices->WhoAmI (MpServices, &BspIndex);
    DEBUG ((
      DEBUG_INFO,
      "CPU DXE Topology TotalProcessors=%u EnabledProcessors=%u CurrentProcessor=%u\n",
      (UINT32)NumberOfProcessors,
      (UINT32)NumberOfEnabledProcessors,
      (!EFI_ERROR (Status)) ? (UINT32)BspIndex : 0U
      ));
  }
}

/**
  Entry point for the CPU Security Analyzer DXE driver.

  @param[in] ImageHandle  The firmware allocated handle for the EFI image.
  @param[in] SystemTable  A pointer to the EFI System Table.

  @retval EFI_SUCCESS     CPU security analysis completed successfully.
**/
EFI_STATUS
EFIAPI
CpuSecurityAnalyzerDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  AnalyzeCpuSecurity ("DXE");
  AnalyzeMpTopology ();
  return EFI_SUCCESS;
}
