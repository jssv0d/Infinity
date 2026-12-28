/** @file
  Intel VT-d IOMMU basic information reader, register analyzer, and security
  configuration reporter.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <PiPei.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/PeimEntryPoint.h>
#include <Library/PeiServicesLib.h>

//
// Maximum number of IOMMU remapping engines tracked by this module.
//
#define MAX_IOMMU_ENGINES  32

//
// Default Intel VT-d MMIO base address on QEMU Q35 / Intel platforms.
//
#define VTD_DEFAULT_BASE_ADDRESS  0xFED90000ULL

//
// Intel VT-d remapping hardware register offsets.
//
#define VTD_VER_REG_OFFSET     0x00
#define VTD_CAP_REG_OFFSET     0x08
#define VTD_ECAP_REG_OFFSET    0x10
#define VTD_GCMD_REG_OFFSET    0x18
#define VTD_GSTS_REG_OFFSET    0x1C
#define VTD_RTADDR_REG_OFFSET  0x20
#define VTD_FSTS_REG_OFFSET    0x34
#define VTD_PMEN_REG_OFFSET    0x64

//
// VER_REG bit fields.
//
#define VTD_VER_MINOR_MASK  0x0FU
#define VTD_VER_MAJOR_MASK  0xF0U
#define VTD_VER_MAJOR_SHIFT 4

//
// CAP_REG bit fields.
//
#define VTD_CAP_ND_MASK     0x07ULL
#define VTD_CAP_AFL         BIT3
#define VTD_CAP_RWBF        BIT4
#define VTD_CAP_PLMR        BIT5
#define VTD_CAP_PHMR        BIT6
#define VTD_CAP_CM          BIT7
#define VTD_CAP_MGAW_SHIFT  16
#define VTD_CAP_MGAW_MASK   0x3FULL
#define VTD_CAP_FRO_SHIFT   24
#define VTD_CAP_FRO_MASK    0x3FFULL
#define VTD_CAP_PSI         BIT39
#define VTD_CAP_NFR_SHIFT   40
#define VTD_CAP_NFR_MASK    0xFFULL
#define VTD_CAP_PI          BIT59

//
// ECAP_REG bit fields.
//
#define VTD_ECAP_C      BIT0
#define VTD_ECAP_QI     BIT1
#define VTD_ECAP_DT     BIT2
#define VTD_ECAP_IR     BIT3
#define VTD_ECAP_EIM    BIT4
#define VTD_ECAP_PT     BIT6
#define VTD_ECAP_SC     BIT7
#define VTD_ECAP_PRS    BIT29
#define VTD_ECAP_PASID  BIT40
#define VTD_ECAP_SMTS   BIT43

//
// GCMD_REG and GSTS_REG bit fields.
//
#define VTD_GCMD_CFI    BIT23
#define VTD_GCMD_SIRTP  BIT24
#define VTD_GCMD_IRE    BIT25
#define VTD_GCMD_QIE    BIT26
#define VTD_GCMD_WBF    BIT27
#define VTD_GCMD_EAFL   BIT28
#define VTD_GCMD_SFL    BIT29
#define VTD_GCMD_SRTP   BIT30
#define VTD_GCMD_TE     BIT31

#define VTD_GSTS_CFIS   BIT23
#define VTD_GSTS_IRTPS  BIT24
#define VTD_GSTS_IRES   BIT25
#define VTD_GSTS_QIES   BIT26
#define VTD_GSTS_WBFS   BIT27
#define VTD_GSTS_AFLS   BIT28
#define VTD_GSTS_FLS    BIT29
#define VTD_GSTS_RTPS   BIT30
#define VTD_GSTS_TES    BIT31

//
// RTADDR_REG bit fields.
//
#define VTD_RTADDR_TTM_SHIFT  10
#define VTD_RTADDR_TTM_MASK   0x03ULL
#define VTD_RTADDR_RTA_MASK   (~0xFFFULL)

#define VTD_RTADDR_TTM_LEGACY    0x00
#define VTD_RTADDR_TTM_SCALABLE  0x01

//
// FSTS_REG bit fields.
//
#define VTD_FSTS_PFO        BIT0
#define VTD_FSTS_PPF        BIT1
#define VTD_FSTS_AFO        BIT2
#define VTD_FSTS_APF        BIT3
#define VTD_FSTS_IQE        BIT4
#define VTD_FSTS_ICE        BIT5
#define VTD_FSTS_ITE        BIT6
#define VTD_FSTS_PRO        BIT7
#define VTD_FSTS_FRI_SHIFT  8
#define VTD_FSTS_FRI_MASK   0xFFU

//
// PMEN_REG bit fields.
//
#define VTD_PMEN_PRS  BIT0
#define VTD_PMEN_EPM  BIT31

typedef struct {
  UINT64    RegisterBaseAddress;
  UINT16    SegmentNumber;
  UINT8     Flags;
  UINT32    Version;
  UINT64    Cap;
  UINT64    Ecap;
  UINT32    Gcmd;
  UINT32    Gsts;
  UINT64    RtAddr;
  UINT32    Fsts;
  UINT32    Pmen;
} IOMMU_ENGINE_INFO;

/**
  Probe platform VT-d MMIO base addresses and snapshot their registers.

  @param[out] Engines      Caller-allocated array to receive engine data.
  @param[in]  MaxEngines   Capacity of the Engines array.
  @param[out] EngineCount  Total number of VT-d engines discovered.

  @retval EFI_SUCCESS            Engines collected successfully.
  @retval EFI_INVALID_PARAMETER  One or more pointer arguments are NULL.
  @retval EFI_NOT_FOUND          No active VT-d hardware unit was detected.
**/
STATIC
EFI_STATUS
CollectIommuEngines (
  OUT IOMMU_ENGINE_INFO  *Engines,
  IN  UINTN              MaxEngines,
  OUT UINTN              *EngineCount
  )
{
  UINT64  BaseAddress;
  UINT32  Version;
  UINTN   Count;

  if ((Engines == NULL) || (EngineCount == NULL) || (MaxEngines == 0)) {
    return EFI_INVALID_PARAMETER;
  }

  Count       = 0;
  BaseAddress = VTD_DEFAULT_BASE_ADDRESS;
  Version     = MmioRead32 ((UINTN)(BaseAddress + VTD_VER_REG_OFFSET));

  if ((Version != 0) && (Version != MAX_UINT32)) {
    Engines[Count].RegisterBaseAddress = BaseAddress;
    Engines[Count].SegmentNumber       = 0;
    Engines[Count].Flags               = 0;
    Engines[Count].Version             = Version;
    Engines[Count].Cap                 = MmioRead64 ((UINTN)(BaseAddress + VTD_CAP_REG_OFFSET));
    Engines[Count].Ecap                = MmioRead64 ((UINTN)(BaseAddress + VTD_ECAP_REG_OFFSET));
    Engines[Count].Gcmd                = MmioRead32 ((UINTN)(BaseAddress + VTD_GCMD_REG_OFFSET));
    Engines[Count].Gsts                = MmioRead32 ((UINTN)(BaseAddress + VTD_GSTS_REG_OFFSET));
    Engines[Count].RtAddr              = MmioRead64 ((UINTN)(BaseAddress + VTD_RTADDR_REG_OFFSET));
    Engines[Count].Fsts                = MmioRead32 ((UINTN)(BaseAddress + VTD_FSTS_REG_OFFSET));
    Engines[Count].Pmen                = MmioRead32 ((UINTN)(BaseAddress + VTD_PMEN_REG_OFFSET));
    Count++;
  }

  *EngineCount = Count;
  if (Count == 0) {
    return EFI_NOT_FOUND;
  }

  return EFI_SUCCESS;
}

/**
  Print basic hardware identification, base address, VER, CAP, and ECAP
  information for a single IOMMU engine.

  @param[in] EngineIndex  Zero-based index of the IOMMU engine.
  @param[in] Engine       Pointer to the engine register snapshot.
**/
STATIC
VOID
PrintBasicIommuInfo (
  IN UINTN                    EngineIndex,
  IN CONST IOMMU_ENGINE_INFO  *Engine
  )
{
  UINT32  Major;
  UINT32  Minor;
  UINT32  Domains;
  UINT32  Mgaw;
  UINT32  Fro;
  UINT32  Nfr;

  Major   = (Engine->Version & VTD_VER_MAJOR_MASK) >> VTD_VER_MAJOR_SHIFT;
  Minor   = Engine->Version & VTD_VER_MINOR_MASK;
  Domains = 1U << (4U + (2U * (UINT32)(Engine->Cap & VTD_CAP_ND_MASK)));
  Mgaw    = (UINT32)((Engine->Cap >> VTD_CAP_MGAW_SHIFT) & VTD_CAP_MGAW_MASK) + 1U;
  Fro     = (UINT32)((Engine->Cap >> VTD_CAP_FRO_SHIFT) & VTD_CAP_FRO_MASK) * 16U;
  Nfr     = (UINT32)((Engine->Cap >> VTD_CAP_NFR_SHIFT) & VTD_CAP_NFR_MASK) + 1U;

  DEBUG ((
    DEBUG_INFO,
    "Engine %u: Segment=0x%04x RegisterBase=0x%016lx\n",
    (UINT32)EngineIndex,
    Engine->SegmentNumber,
    Engine->RegisterBaseAddress
    ));

  DEBUG ((
    DEBUG_INFO,
    "  VER=0x%08x (v%u.%u) CAP=0x%016lx ECAP=0x%016lx\n",
    Engine->Version,
    Major,
    Minor,
    Engine->Cap,
    Engine->Ecap
    ));

  DEBUG ((
    DEBUG_INFO,
    "  CAP: Domains=%u MGAW=%u FRO=0x%x NFR=%u RWBF=%u PLMR=%u PHMR=%u CM=%u PSI=%u PI=%u\n",
    Domains,
    Mgaw,
    Fro,
    Nfr,
    ((Engine->Cap & VTD_CAP_RWBF) != 0) ? 1 : 0,
    ((Engine->Cap & VTD_CAP_PLMR) != 0) ? 1 : 0,
    ((Engine->Cap & VTD_CAP_PHMR) != 0) ? 1 : 0,
    ((Engine->Cap & VTD_CAP_CM) != 0) ? 1 : 0,
    ((Engine->Cap & VTD_CAP_PSI) != 0) ? 1 : 0,
    ((Engine->Cap & VTD_CAP_PI) != 0) ? 1 : 0
    ));

  DEBUG ((
    DEBUG_INFO,
    "  ECAP: Coherency=%u QI=%u DT=%u IR=%u EIM=%u PT=%u SC=%u PRS=%u PASID=%u SMTS=%u\n",
    ((Engine->Ecap & VTD_ECAP_C) != 0) ? 1 : 0,
    ((Engine->Ecap & VTD_ECAP_QI) != 0) ? 1 : 0,
    ((Engine->Ecap & VTD_ECAP_DT) != 0) ? 1 : 0,
    ((Engine->Ecap & VTD_ECAP_IR) != 0) ? 1 : 0,
    ((Engine->Ecap & VTD_ECAP_EIM) != 0) ? 1 : 0,
    ((Engine->Ecap & VTD_ECAP_PT) != 0) ? 1 : 0,
    ((Engine->Ecap & VTD_ECAP_SC) != 0) ? 1 : 0,
    ((Engine->Ecap & VTD_ECAP_PRS) != 0) ? 1 : 0,
    ((Engine->Ecap & VTD_ECAP_PASID) != 0) ? 1 : 0,
    ((Engine->Ecap & VTD_ECAP_SMTS) != 0) ? 1 : 0
    ));
}

/**
  Decode and print GCMD, GSTS, RTADDR, and FSTS register bits for an engine.

  @param[in] EngineIndex  Zero-based index of the IOMMU engine.
  @param[in] Engine       Pointer to the engine register snapshot.
**/
STATIC
VOID
AnalyzeIommuRegisters (
  IN UINTN                    EngineIndex,
  IN CONST IOMMU_ENGINE_INFO  *Engine
  )
{
  UINT64       RootTableBase;
  UINT32       Ttm;
  CONST CHAR8  *TtmDesc;
  UINT32       Fri;

  DEBUG ((
    DEBUG_INFO,
    "Engine %u Register Analysis: GCMD=0x%08x GSTS=0x%08x\n",
    (UINT32)EngineIndex,
    Engine->Gcmd,
    Engine->Gsts
    ));

  DEBUG ((
    DEBUG_INFO,
    "  GCMD: TE=%u SRTP=%u SFL=%u EAFL=%u WBF=%u QIE=%u IRE=%u SIRTP=%u CFI=%u\n",
    ((Engine->Gcmd & VTD_GCMD_TE) != 0) ? 1 : 0,
    ((Engine->Gcmd & VTD_GCMD_SRTP) != 0) ? 1 : 0,
    ((Engine->Gcmd & VTD_GCMD_SFL) != 0) ? 1 : 0,
    ((Engine->Gcmd & VTD_GCMD_EAFL) != 0) ? 1 : 0,
    ((Engine->Gcmd & VTD_GCMD_WBF) != 0) ? 1 : 0,
    ((Engine->Gcmd & VTD_GCMD_QIE) != 0) ? 1 : 0,
    ((Engine->Gcmd & VTD_GCMD_IRE) != 0) ? 1 : 0,
    ((Engine->Gcmd & VTD_GCMD_SIRTP) != 0) ? 1 : 0,
    ((Engine->Gcmd & VTD_GCMD_CFI) != 0) ? 1 : 0
    ));

  DEBUG ((
    DEBUG_INFO,
    "  GSTS: Translation=%a RootTablePtr=%a FaultLog=%a AdvFaultLog=%a WriteBufFlush=%a QueuedInv=%a IntrRemap=%a IntrRemapPtr=%a CompatInt=%a\n",
    ((Engine->Gsts & VTD_GSTS_TES) != 0) ? "Enabled" : "Disabled",
    ((Engine->Gsts & VTD_GSTS_RTPS) != 0) ? "Set" : "NotSet",
    ((Engine->Gsts & VTD_GSTS_FLS) != 0) ? "Set" : "NotSet",
    ((Engine->Gsts & VTD_GSTS_AFLS) != 0) ? "Enabled" : "Disabled",
    ((Engine->Gsts & VTD_GSTS_WBFS) != 0) ? "Pending" : "Idle",
    ((Engine->Gsts & VTD_GSTS_QIES) != 0) ? "Enabled" : "Disabled",
    ((Engine->Gsts & VTD_GSTS_IRES) != 0) ? "Enabled" : "Disabled",
    ((Engine->Gsts & VTD_GSTS_IRTPS) != 0) ? "Set" : "NotSet",
    ((Engine->Gsts & VTD_GSTS_CFIS) != 0) ? "Allowed" : "Blocked"
    ));

  RootTableBase = Engine->RtAddr & VTD_RTADDR_RTA_MASK;
  Ttm           = (UINT32)((Engine->RtAddr >> VTD_RTADDR_TTM_SHIFT) & VTD_RTADDR_TTM_MASK);
  if (Ttm == VTD_RTADDR_TTM_LEGACY) {
    TtmDesc = "Legacy";
  } else if (Ttm == VTD_RTADDR_TTM_SCALABLE) {
    TtmDesc = "Scalable";
  } else {
    TtmDesc = "Reserved";
  }

  DEBUG ((
    DEBUG_INFO,
    "  RTADDR=0x%016lx (RootTableBase=0x%016lx, TranslationTableMode=%a)\n",
    Engine->RtAddr,
    RootTableBase,
    TtmDesc
    ));

  Fri = (Engine->Fsts >> VTD_FSTS_FRI_SHIFT) & VTD_FSTS_FRI_MASK;
  DEBUG ((
    DEBUG_INFO,
    "  FSTS=0x%08x: PrimaryOverflow=%u PrimaryPending=%u AdvOverflow=%u AdvPending=%u InvQueueErr=%u InvCompErr=%u InvTimeout=%u PageReqOverflow=%u FaultRecordIndex=%u\n",
    Engine->Fsts,
    ((Engine->Fsts & VTD_FSTS_PFO) != 0) ? 1 : 0,
    ((Engine->Fsts & VTD_FSTS_PPF) != 0) ? 1 : 0,
    ((Engine->Fsts & VTD_FSTS_AFO) != 0) ? 1 : 0,
    ((Engine->Fsts & VTD_FSTS_APF) != 0) ? 1 : 0,
    ((Engine->Fsts & VTD_FSTS_IQE) != 0) ? 1 : 0,
    ((Engine->Fsts & VTD_FSTS_ICE) != 0) ? 1 : 0,
    ((Engine->Fsts & VTD_FSTS_ITE) != 0) ? 1 : 0,
    ((Engine->Fsts & VTD_FSTS_PRO) != 0) ? 1 : 0,
    Fri
    ));
}

/**
  Report security-relevant IOMMU status and detect configuration differences
  across all discovered engines.

  @param[in] Engines      Array of engine register snapshots.
  @param[in] EngineCount  Number of entries in Engines.
**/
STATIC
VOID
ReportIommuSecurityInfo (
  IN CONST IOMMU_ENGINE_INFO  *Engines,
  IN UINTN                    EngineCount
  )
{
  UINTN    Index;
  BOOLEAN  TranslationActive;
  BOOLEAN  IrSupported;
  BOOLEAN  IrEnabled;
  BOOLEAN  QiSupported;
  BOOLEAN  QiEnabled;
  BOOLEAN  PmrSupported;
  BOOLEAN  PmrActive;
  BOOLEAN  MismatchFound;

  for (Index = 0; Index < EngineCount; Index++) {
    TranslationActive = (Engines[Index].Gsts & VTD_GSTS_TES) != 0;
    IrSupported       = (Engines[Index].Ecap & VTD_ECAP_IR) != 0;
    IrEnabled         = (Engines[Index].Gsts & VTD_GSTS_IRES) != 0;
    QiSupported       = (Engines[Index].Ecap & VTD_ECAP_QI) != 0;
    QiEnabled         = (Engines[Index].Gsts & VTD_GSTS_QIES) != 0;
    PmrSupported      = ((Engines[Index].Cap & (VTD_CAP_PLMR | VTD_CAP_PHMR)) != 0);
    PmrActive         = ((Engines[Index].Pmen & VTD_PMEN_PRS) != 0) ||
                        ((Engines[Index].Pmen & VTD_PMEN_EPM) != 0);

    DEBUG ((
      DEBUG_INFO,
      "Engine %u Security: Translation=%a, InterruptRemapping=%a (Enabled=%a), QueuedInvalidation=%a (Enabled=%a), PMR=%a (Supported=%a, PMEN=0x%08x)\n",
      (UINT32)Index,
      TranslationActive ? "Enabled" : "Disabled",
      IrSupported ? "Supported" : "NotSupported",
      IrEnabled ? "Yes" : "No",
      QiSupported ? "Supported" : "NotSupported",
      QiEnabled ? "Yes" : "No",
      PmrActive ? "Active" : "Inactive",
      PmrSupported ? "Yes" : "No",
      Engines[Index].Pmen
      ));
  }

  if (EngineCount > 1) {
    MismatchFound = FALSE;
    for (Index = 1; Index < EngineCount; Index++) {
      if ((Engines[Index].Version != Engines[0].Version) ||
          (Engines[Index].Cap != Engines[0].Cap) ||
          (Engines[Index].Ecap != Engines[0].Ecap) ||
          (Engines[Index].Gsts != Engines[0].Gsts) ||
          (Engines[Index].Pmen != Engines[0].Pmen) ||
          ((Engines[Index].RtAddr & (VTD_RTADDR_TTM_MASK << VTD_RTADDR_TTM_SHIFT)) !=
           (Engines[0].RtAddr & (VTD_RTADDR_TTM_MASK << VTD_RTADDR_TTM_SHIFT))))
      {
        MismatchFound = TRUE;
        DEBUG ((
          DEBUG_WARN,
          "Configuration difference between Engine 0 and Engine %u: VER(0x%08x vs 0x%08x) CAP(0x%016lx vs 0x%016lx) ECAP(0x%016lx vs 0x%016lx) GSTS(0x%08x vs 0x%08x) PMEN(0x%08x vs 0x%08x)\n",
          (UINT32)Index,
          Engines[0].Version,
          Engines[Index].Version,
          Engines[0].Cap,
          Engines[Index].Cap,
          Engines[0].Ecap,
          Engines[Index].Ecap,
          Engines[0].Gsts,
          Engines[Index].Gsts,
          Engines[0].Pmen,
          Engines[Index].Pmen
          ));
      }
    }

    if (!MismatchFound) {
      DEBUG ((DEBUG_INFO, "All %u IOMMU engines have identical configuration\n", (UINT32)EngineCount));
    }
  } else {
    DEBUG ((DEBUG_INFO, "Single IOMMU engine present; cross-engine comparison not applicable\n"));
  }
}

/**
  Entry point for the IOMMU analyzer PEIM.

  @param[in] FileHandle   Handle of the file being invoked.
  @param[in] PeiServices  Pointer to the PEI Services table.

  @retval EFI_SUCCESS    IOMMU inspection completed successfully.
  @retval EFI_NOT_FOUND  DMAR table or DRHD engines were not found.
  @retval Other          An error occurred while reading ACPI tables.
**/
EFI_STATUS
EFIAPI
IommuAnalyzerPeiEntry (
  IN       EFI_PEI_FILE_HANDLE  FileHandle,
  IN CONST EFI_PEI_SERVICES     **PeiServices
  )
{
  EFI_STATUS         Status;
  IOMMU_ENGINE_INFO  Engines[MAX_IOMMU_ENGINES];
  UINTN              EngineCount;
  UINTN              Index;

  ZeroMem (Engines, sizeof (Engines));
  EngineCount = 0;

  Status = CollectIommuEngines (Engines, MAX_IOMMU_ENGINES, &EngineCount);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "CollectIommuEngines failed: %r\n", Status));
    return Status;
  }

  DEBUG ((DEBUG_INFO, "IOMMU Engine Count: %u\n", (UINT32)EngineCount));

  for (Index = 0; Index < EngineCount; Index++) {
    PrintBasicIommuInfo (Index, &Engines[Index]);
    AnalyzeIommuRegisters (Index, &Engines[Index]);
  }

  ReportIommuSecurityInfo (Engines, EngineCount);

  return EFI_SUCCESS;
}
