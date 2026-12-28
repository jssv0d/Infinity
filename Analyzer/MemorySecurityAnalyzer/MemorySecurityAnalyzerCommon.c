/** @file
  Common Memory Security Analyzer implementation for MTRRs, PAT, and paging
  protection controls.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include "MemorySecurityAnalyzerCommon.h"

/**
  Convert an x86 MTRR/PAT memory type code to a short ASCII string.

  @param[in] MemoryType  MTRR or PAT memory type value.

  @return Pointer to a constant ASCII string.
**/
CONST CHAR8 *
EFIAPI
GetMtrrTypeString (
  IN UINT8  MemoryType
  )
{
  switch (MemoryType) {
    case 0x00:
      return "UC";
    case 0x01:
      return "WC";
    case 0x04:
      return "WT";
    case 0x05:
      return "WP";
    case 0x06:
      return "WB";
    case 0x07:
      return "UC-";
    default:
      return "Reserved";
  }
}

/**
  Inspect and log architectural memory protection state (paging, WP, SMEP,
  SMAP, PKE, NXE), PAT, and variable MTRR ranges.

  @param[in] PhaseName  Short ASCII label identifying the firmware phase.
**/
VOID
EFIAPI
AnalyzeMemoryProtectionRegisters (
  IN CONST CHAR8  *PhaseName
  )
{
  UINTN   Cr0;
  UINTN   Cr4;
  UINT64  Efer;
  UINT64  Pat;
  UINT64  MtrrCap;
  UINT64  MtrrDefType;
  UINT32  RegEax;
  UINT32  RegEbx;
  UINT32  RegEcx;
  UINT32  RegEdx;
  UINT8   PhysBits;
  UINT64  PhysAddrMask;
  UINTN   VarCount;
  UINTN   Index;
  UINT64  PhysBase;
  UINT64  PhysMask;
  UINT64  RangeBase;
  UINT64  RangeMaskBits;
  UINT64  RangeSize;

  Cr0  = AsmReadCr0 ();
  Cr4  = AsmReadCr4 ();
  Efer = AsmReadMsr64 (MSR_IA32_EFER);
  Pat  = AsmReadMsr64 (MSR_IA32_PAT);

  DEBUG ((
    DEBUG_INFO,
    "Memory %a Protection PG=%u WP=%u PAE=%u LA57=%u SMEP=%u SMAP=%u PKE=%u NXE=%u\n",
    PhaseName,
    ((Cr0 & BIT31) != 0) ? 1 : 0,
    ((Cr0 & BIT16) != 0) ? 1 : 0,
    ((Cr4 & BIT5) != 0) ? 1 : 0,
    ((Cr4 & BIT12) != 0) ? 1 : 0,
    ((Cr4 & BIT20) != 0) ? 1 : 0,
    ((Cr4 & BIT21) != 0) ? 1 : 0,
    ((Cr4 & BIT22) != 0) ? 1 : 0,
    ((Efer & BIT11) != 0) ? 1 : 0
    ));

  DEBUG ((
    DEBUG_INFO,
    "Memory %a IA32_PAT=0x%016lx PA0=%a PA1=%a PA2=%a PA3=%a PA4=%a PA5=%a PA6=%a PA7=%a\n",
    PhaseName,
    Pat,
    GetMtrrTypeString ((UINT8)(Pat & 0x07U)),
    GetMtrrTypeString ((UINT8)((Pat >> 8) & 0x07U)),
    GetMtrrTypeString ((UINT8)((Pat >> 16) & 0x07U)),
    GetMtrrTypeString ((UINT8)((Pat >> 24) & 0x07U)),
    GetMtrrTypeString ((UINT8)((Pat >> 32) & 0x07U)),
    GetMtrrTypeString ((UINT8)((Pat >> 40) & 0x07U)),
    GetMtrrTypeString ((UINT8)((Pat >> 48) & 0x07U)),
    GetMtrrTypeString ((UINT8)((Pat >> 56) & 0x07U))
    ));

  PhysBits = 36U;
  AsmCpuid (0x80000000, &RegEax, &RegEbx, &RegEcx, &RegEdx);
  if (RegEax >= 0x80000008U) {
    AsmCpuid (0x80000008, &RegEax, &RegEbx, &RegEcx, &RegEdx);
    if ((RegEax & 0xFFU) >= 32U) {
      PhysBits = (UINT8)(RegEax & 0xFFU);
    }
  }
  if (PhysBits >= 64U) {
    PhysAddrMask = MAX_UINT64;
  } else {
    PhysAddrMask = (LShiftU64 (1ULL, PhysBits) - 1ULL);
  }

  MtrrCap     = AsmReadMsr64 (MSR_IA32_MTRRCAP);
  MtrrDefType = AsmReadMsr64 (MSR_IA32_MTRR_DEF_TYPE);
  VarCount    = (UINTN)(MtrrCap & 0xFFU);

  DEBUG ((
    DEBUG_INFO,
    "Memory %a MTRR Enable=%u FixedEnable=%u DefaultType=%a VariableCount=%u\n",
    PhaseName,
    ((MtrrDefType & BIT11) != 0) ? 1 : 0,
    ((MtrrDefType & BIT10) != 0) ? 1 : 0,
    GetMtrrTypeString ((UINT8)(MtrrDefType & 0x07U)),
    (UINT32)VarCount
    ));

  if (VarCount > MAX_VARIABLE_MTRRS_LOG) {
    VarCount = MAX_VARIABLE_MTRRS_LOG;
  }

  for (Index = 0; Index < VarCount; Index++) {
    PhysBase = AsmReadMsr64 ((UINT32)(MSR_IA32_MTRR_PHYSBASE0 + (Index * 2U)));
    PhysMask = AsmReadMsr64 ((UINT32)(MSR_IA32_MTRR_PHYSMASK0 + (Index * 2U)));
    if ((PhysMask & BIT11) != 0) {
      RangeBase     = PhysBase & PhysAddrMask & ~0xFFFULL;
      RangeMaskBits = PhysMask & PhysAddrMask & ~0xFFFULL;
      RangeSize     = (~RangeMaskBits & PhysAddrMask) + 1ULL;
      DEBUG ((
        DEBUG_INFO,
        "Memory %a MTRR %u Base=0x%016lx Size=0x%016lx Type=%a\n",
        PhaseName,
        (UINT32)Index,
        RangeBase,
        RangeSize,
        GetMtrrTypeString ((UINT8)(PhysBase & 0xFFU))
        ));
    }
  }
}
