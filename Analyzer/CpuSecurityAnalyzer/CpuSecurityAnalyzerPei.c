/** @file
  CPU Security Analyzer PEIM entry point.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <PiPei.h>
#include <Library/PeimEntryPoint.h>
#include "CpuSecurityAnalyzerCommon.h"

/**
  Entry point for the CPU Security Analyzer PEIM.

  @param[in] FileHandle   Handle of the file being invoked.
  @param[in] PeiServices  Pointer to the PEI Services table.

  @retval EFI_SUCCESS     CPU security analysis completed successfully.
**/
EFI_STATUS
EFIAPI
CpuSecurityAnalyzerPeiEntry (
  IN       EFI_PEI_FILE_HANDLE  FileHandle,
  IN CONST EFI_PEI_SERVICES     **PeiServices
  )
{
  AnalyzeCpuSecurity ("PEI");
  return EFI_SUCCESS;
}
