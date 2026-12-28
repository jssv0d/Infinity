/** @file
  Common definitions and declarations for the Memory Security Analyzer.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#ifndef MEMORY_SECURITY_ANALYZER_COMMON_H_
#define MEMORY_SECURITY_ANALYZER_COMMON_H_

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>

#define MSR_IA32_MTRRCAP         0x000000FEU
#define MSR_IA32_MTRR_DEF_TYPE   0x000002FFU
#define MSR_IA32_MTRR_PHYSBASE0  0x00000200U
#define MSR_IA32_MTRR_PHYSMASK0  0x00000201U
#define MSR_IA32_PAT             0x00000277U
#define MSR_IA32_EFER            0xC0000080U

#define MAX_VARIABLE_MTRRS_LOG   16U

/**
  Convert an x86 MTRR/PAT memory type code to a short ASCII string.

  @param[in] MemoryType  3-bit or 8-bit MTRR/PAT memory type value.

  @return Pointer to a constant ASCII string.
**/
CONST CHAR8 *
EFIAPI
GetMtrrTypeString (
  IN UINT8  MemoryType
  );

/**
  Inspect and log architectural memory protection state (paging, WP, SMEP,
  SMAP, PKE, NXE), PAT, and variable MTRR ranges.

  @param[in] PhaseName  Short ASCII label identifying the firmware phase.
**/
VOID
EFIAPI
AnalyzeMemoryProtectionRegisters (
  IN CONST CHAR8  *PhaseName
  );

#endif
