/** @file
  SMM Security Analyzer SMM driver.
  Executes inside System Management Mode (SMM) to inspect SMST topology,
  SMM CPU execution protections (CR0, CR4, EFER, SMRR), and SMM protocol
  readiness at SmmReadyToLock.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <PiSmm.h>
#include <Protocol/SmmAccess2.h>
#include <Protocol/SmmBase2.h>
#include <Protocol/SmmCpu.h>
#include <Protocol/SmmReadyToLock.h>
#include <Protocol/SmmSwDispatch2.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/SmmServicesTableLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>

#define MSR_IA32_MTRRCAP        0x000000FEU
#define MSR_IA32_SMRR_PHYSBASE  0x000001F2U
#define MSR_IA32_SMRR_PHYSMASK  0x000001F3U
#define MSR_IA32_EFER           0xC0000080U

/**
  Inspect SMM execution environment, CPU protection registers, SMRR MSRs,
  and SMM protocol availability from inside SMM.

  @param[in] StageLabel  Short ASCII label for the SMM inspection point.
**/
STATIC
VOID
AnalyzeSmmEnvironment (
  IN CONST CHAR8  *StageLabel
  )
{
  EFI_STATUS                   Status;
  UINTN                        Cr0;
  UINTN                        Cr3;
  UINTN                        Cr4;
  UINT64                       Efer;
  UINT64                       MtrrCap;
  UINT64                       SmrrBase;
  UINT64                       SmrrMask;
  UINT64                       SmrrPhysBase;
  UINT64                       SmrrSize;
  EFI_SMM_CPU_PROTOCOL         *SmmCpu;
  EFI_SMM_SW_DISPATCH2_PROTOCOL *SwDispatch;

  if (gSmst == NULL) {
    return;
  }

  DEBUG ((
    DEBUG_INFO,
    "SMM %a SMST Revision=0x%08x NumberOfCpus=%u CurrentCpu=%u TableEntries=%u\n",
    StageLabel,
    gSmst->Hdr.Revision,
    (UINT32)gSmst->NumberOfCpus,
    (UINT32)gSmst->CurrentlyExecutingCpu,
    (UINT32)gSmst->NumberOfTableEntries
    ));

  Cr0  = AsmReadCr0 ();
  Cr3  = AsmReadCr3 ();
  Cr4  = AsmReadCr4 ();
  Efer = AsmReadMsr64 (MSR_IA32_EFER);

  DEBUG ((
    DEBUG_INFO,
    "SMM %a CPU CR0=0x%016lx (WP=%u PG=%u) CR3=0x%016lx CR4=0x%016lx (PAE=%u SMEP=%u SMAP=%u CET=%u) EFER=0x%016lx (NXE=%u)\n",
    StageLabel,
    (UINT64)Cr0,
    ((Cr0 & BIT16) != 0) ? 1 : 0,
    ((Cr0 & BIT31) != 0) ? 1 : 0,
    (UINT64)Cr3,
    (UINT64)Cr4,
    ((Cr4 & BIT5) != 0) ? 1 : 0,
    ((Cr4 & BIT20) != 0) ? 1 : 0,
    ((Cr4 & BIT21) != 0) ? 1 : 0,
    ((Cr4 & BIT23) != 0) ? 1 : 0,
    Efer,
    ((Efer & BIT11) != 0) ? 1 : 0
    ));

  MtrrCap = AsmReadMsr64 (MSR_IA32_MTRRCAP);
  if ((MtrrCap & BIT11) != 0) {
    SmrrBase     = AsmReadMsr64 (MSR_IA32_SMRR_PHYSBASE);
    SmrrMask     = AsmReadMsr64 (MSR_IA32_SMRR_PHYSMASK);
    SmrrPhysBase = SmrrBase & 0xFFFFF000ULL;
    SmrrSize     = (~(SmrrMask & 0xFFFFF000ULL) & 0xFFFFFFFFULL) + 1ULL;

    DEBUG ((
      DEBUG_INFO,
      "SMM %a SMRR PhysBase=0x%016lx (Base=0x%08x Type=0x%02x) PhysMask=0x%016lx (Valid=%u EstSize=0x%08x)\n",
      StageLabel,
      SmrrBase,
      (UINT32)SmrrPhysBase,
      (UINT32)(SmrrBase & 0xFFU),
      SmrrMask,
      ((SmrrMask & BIT11) != 0) ? 1 : 0,
      (UINT32)SmrrSize
      ));
  } else {
    DEBUG ((DEBUG_INFO, "SMM %a SMRR Supported=No\n", StageLabel));
  }

  Status = gSmst->SmmLocateProtocol (&gEfiSmmCpuProtocolGuid, NULL, (VOID **)&SmmCpu);
  DEBUG ((
    DEBUG_INFO,
    "SMM %a SmmCpuProtocol=%a\n",
    StageLabel,
    (!EFI_ERROR (Status) && (SmmCpu != NULL)) ? "Present" : "Absent"
    ));

  Status = gSmst->SmmLocateProtocol (&gEfiSmmSwDispatch2ProtocolGuid, NULL, (VOID **)&SwDispatch);
  DEBUG ((
    DEBUG_INFO,
    "SMM %a SmmSwDispatch2Protocol=%a MaxSmiValue=%u\n",
    StageLabel,
    (!EFI_ERROR (Status) && (SwDispatch != NULL)) ? "Present" : "Absent",
    (!EFI_ERROR (Status) && (SwDispatch != NULL)) ? (UINT32)SwDispatch->MaximumSwiValue : 0U
    ));
}

/**
  SmmReadyToLock protocol notification callback inside SMM.

  @param[in] Protocol   Points to the protocol's unique identifier.
  @param[in] Interface  Points to the interface instance.
  @param[in] Handle     The handle on which the interface was installed.

  @retval EFI_SUCCESS   Callback executed successfully.
**/
STATIC
EFI_STATUS
EFIAPI
OnSmmReadyToLock (
  IN CONST EFI_GUID  *Protocol,
  IN VOID            *Interface,
  IN EFI_HANDLE      Handle
  )
{
  AnalyzeSmmEnvironment ("ReadyToLock");
  return EFI_SUCCESS;
}

/**
  Entry point for the SMM Security Analyzer SMM driver.

  @param[in] ImageHandle  The firmware allocated handle for the EFI image.
  @param[in] SystemTable  A pointer to the EFI System Table.

  @retval EFI_SUCCESS     SMM security analysis and ReadyToLock registration succeeded.
  @retval Other           Failed to locate SmmBase2 or verify SMM execution.
**/
EFI_STATUS
EFIAPI
SmmSecurityAnalyzerSmmEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS              Status;
  EFI_SMM_BASE2_PROTOCOL  *SmmBase2;
  BOOLEAN                 InSmm;
  VOID                    *Registration;

  Status = gBS->LocateProtocol (&gEfiSmmBase2ProtocolGuid, NULL, (VOID **)&SmmBase2);
  if (EFI_ERROR (Status) || (SmmBase2 == NULL)) {
    return Status;
  }

  InSmm  = FALSE;
  Status = SmmBase2->InSmm (SmmBase2, &InSmm);
  if (EFI_ERROR (Status) || !InSmm) {
    return EFI_UNSUPPORTED;
  }

  AnalyzeSmmEnvironment ("Init");

  Registration = NULL;
  gSmst->SmmRegisterProtocolNotify (
           &gEfiSmmReadyToLockProtocolGuid,
           OnSmmReadyToLock,
           &Registration
           );

  return EFI_SUCCESS;
}
