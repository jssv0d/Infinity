/** @file
  Common CPU architecture and security feature analysis implementation.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include "CpuSecurityAnalyzerCommon.h"

/**
  Read and log CPU vendor string, brand string, family/model/stepping,
  and microcode revision.

  @param[in]  PhaseName      Firmware phase label.
  @param[out] MaxStdLeaf     Highest supported standard CPUID leaf.
  @param[out] MaxExtLeaf     Highest supported extended CPUID leaf.
  @param[out] IsIntel        TRUE if vendor string is GenuineIntel.
**/
STATIC
VOID
AnalyzeCpuIdentification (
  IN  CONST CHAR8  *PhaseName,
  OUT UINT32       *MaxStdLeaf,
  OUT UINT32       *MaxExtLeaf,
  OUT BOOLEAN      *IsIntel
  )
{
  UINT32  RegEax;
  UINT32  RegEbx;
  UINT32  RegEcx;
  UINT32  RegEdx;
  CHAR8   Vendor[13];
  CHAR8   Brand[49];
  UINT32  Family;
  UINT32  Model;
  UINT32  Stepping;
  UINT32  ExtFamily;
  UINT32  ExtModel;
  UINT64  MicrocodeMsr;
  UINT32  MicrocodeRev;
  UINTN   LeafIndex;

  AsmCpuid (0x00000000, &RegEax, &RegEbx, &RegEcx, &RegEdx);
  *MaxStdLeaf = RegEax;

  CopyMem (&Vendor[0], &RegEbx, sizeof (UINT32));
  CopyMem (&Vendor[4], &RegEdx, sizeof (UINT32));
  CopyMem (&Vendor[8], &RegEcx, sizeof (UINT32));
  Vendor[12] = '\0';

  *IsIntel = (AsciiStrCmp (Vendor, "GenuineIntel") == 0);

  AsmCpuid (0x80000000, &RegEax, &RegEbx, &RegEcx, &RegEdx);
  *MaxExtLeaf = RegEax;

  ZeroMem (Brand, sizeof (Brand));
  if (*MaxExtLeaf >= 0x80000004U) {
    for (LeafIndex = 0; LeafIndex < 3; LeafIndex++) {
      AsmCpuid (
        (UINT32)(0x80000002U + LeafIndex),
        &RegEax,
        &RegEbx,
        &RegEcx,
        &RegEdx
        );
      CopyMem (&Brand[(LeafIndex * 16) + 0], &RegEax, sizeof (UINT32));
      CopyMem (&Brand[(LeafIndex * 16) + 4], &RegEbx, sizeof (UINT32));
      CopyMem (&Brand[(LeafIndex * 16) + 8], &RegEcx, sizeof (UINT32));
      CopyMem (&Brand[(LeafIndex * 16) + 12], &RegEdx, sizeof (UINT32));
    }
    Brand[48] = '\0';
  } else {
    AsciiStrCpyS (Brand, sizeof (Brand), "Unavailable");
  }

  DEBUG ((
    DEBUG_INFO,
    "CPU %a Vendor=%a MaxStdLeaf=0x%08x MaxExtLeaf=0x%08x\n",
    PhaseName,
    Vendor,
    *MaxStdLeaf,
    *MaxExtLeaf
    ));
  DEBUG ((DEBUG_INFO, "CPU %a Brand=%a\n", PhaseName, Brand));

  if (*MaxStdLeaf >= 1U) {
    AsmCpuid (0x00000001, &RegEax, &RegEbx, &RegEcx, &RegEdx);
    Stepping  = RegEax & 0x0FU;
    Model     = (RegEax >> 4) & 0x0FU;
    Family    = (RegEax >> 8) & 0x0FU;
    ExtModel  = (RegEax >> 16) & 0x0FU;
    ExtFamily = (RegEax >> 20) & 0xFFU;

    if ((Family == 0x06U) || (Family == 0x0FU)) {
      Model |= (ExtModel << 4);
    }
    if (Family == 0x0FU) {
      Family += ExtFamily;
    }

    MicrocodeMsr = AsmReadMsr64 (MSR_IA32_BIOS_SIGN_ID);
    MicrocodeRev = (UINT32)(MicrocodeMsr >> 32);

    DEBUG ((
      DEBUG_INFO,
      "CPU %a Signature=0x%08x Family=0x%x Model=0x%x Stepping=%u ApicId=%u MaxLogical=%u Microcode=0x%08x\n",
      PhaseName,
      RegEax,
      Family,
      Model,
      Stepping,
      (RegEbx >> 24) & 0xFFU,
      (RegEbx >> 16) & 0xFFU,
      MicrocodeRev
      ));
  }
}

/**
  Read and log CR0, CR3, CR4, and IA32_EFER security-related control bits.

  @param[in] PhaseName  Firmware phase label.
**/
STATIC
VOID
AnalyzeControlRegisters (
  IN CONST CHAR8  *PhaseName
  )
{
  UINTN   Cr0;
  UINTN   Cr3;
  UINTN   Cr4;
  UINT64  Efer;

  Cr0  = AsmReadCr0 ();
  Cr3  = AsmReadCr3 ();
  Cr4  = AsmReadCr4 ();
  Efer = AsmReadMsr64 (MSR_IA32_EFER);

  DEBUG ((
    DEBUG_INFO,
    "CPU %a CR0=0x%016lx PE=%u WP=%u NW=%u CD=%u PG=%u\n",
    PhaseName,
    (UINT64)Cr0,
    ((Cr0 & CPU_CR0_PE) != 0) ? 1 : 0,
    ((Cr0 & CPU_CR0_WP) != 0) ? 1 : 0,
    ((Cr0 & CPU_CR0_NW) != 0) ? 1 : 0,
    ((Cr0 & CPU_CR0_CD) != 0) ? 1 : 0,
    ((Cr0 & CPU_CR0_PG) != 0) ? 1 : 0
    ));

  DEBUG ((
    DEBUG_INFO,
    "CPU %a CR3=0x%016lx CR4=0x%016lx PAE=%u VMXE=%u SMXE=%u PCIDE=%u SMEP=%u SMAP=%u PKE=%u CET=%u PKS=%u\n",
    PhaseName,
    (UINT64)Cr3,
    (UINT64)Cr4,
    ((Cr4 & CPU_CR4_PAE) != 0) ? 1 : 0,
    ((Cr4 & CPU_CR4_VMXE) != 0) ? 1 : 0,
    ((Cr4 & CPU_CR4_SMXE) != 0) ? 1 : 0,
    ((Cr4 & CPU_CR4_PCIDE) != 0) ? 1 : 0,
    ((Cr4 & CPU_CR4_SMEP) != 0) ? 1 : 0,
    ((Cr4 & CPU_CR4_SMAP) != 0) ? 1 : 0,
    ((Cr4 & CPU_CR4_PKE) != 0) ? 1 : 0,
    ((Cr4 & CPU_CR4_CET) != 0) ? 1 : 0,
    ((Cr4 & CPU_CR4_PKS) != 0) ? 1 : 0
    ));

  DEBUG ((
    DEBUG_INFO,
    "CPU %a IA32_EFER=0x%016lx SCE=%u LME=%u LMA=%u NXE=%u SVME=%u\n",
    PhaseName,
    Efer,
    ((Efer & CPU_EFER_SCE) != 0) ? 1 : 0,
    ((Efer & CPU_EFER_LME) != 0) ? 1 : 0,
    ((Efer & CPU_EFER_LMA) != 0) ? 1 : 0,
    ((Efer & CPU_EFER_NXE) != 0) ? 1 : 0,
    ((Efer & CPU_EFER_SVME) != 0) ? 1 : 0
    ));
}

/**
  Inspect CPUID security, virtualization, cryptographic, and mitigation leaves,
  and read corresponding architectural MSRs when supported.

  @param[in] PhaseName   Firmware phase label.
  @param[in] MaxStdLeaf  Highest standard CPUID leaf.
  @param[in] MaxExtLeaf  Highest extended CPUID leaf.
  @param[in] IsIntel     TRUE if GenuineIntel.
**/
STATIC
VOID
AnalyzeCpuSecurityCapabilities (
  IN CONST CHAR8  *PhaseName,
  IN UINT32       MaxStdLeaf,
  IN UINT32       MaxExtLeaf,
  IN BOOLEAN      IsIntel
  )
{
  UINT32   RegEax;
  UINT32   RegEbx;
  UINT32   RegEcx;
  UINT32   RegEdx;
  BOOLEAN  VmxSupported;
  BOOLEAN  SmxSupported;
  BOOLEAN  TmeSupported;
  BOOLEAN  ArchCapSupported;
  BOOLEAN  SpecCtrlSupported;
  UINT64   FeatureControl;
  UINT64   ApicBase;
  UINT64   MtrrCap;
  UINT64   ArchCap;
  UINT64   SpecCtrl;
  UINT64   TmeCap;
  UINT64   TmeAct;
  UINT64   DebugCtl;
  UINT64   SmrrBase;
  UINT64   SmrrMask;

  VmxSupported      = FALSE;
  SmxSupported      = FALSE;
  TmeSupported      = FALSE;
  ArchCapSupported  = FALSE;
  SpecCtrlSupported = FALSE;

  if (MaxStdLeaf >= 1U) {
    AsmCpuid (0x00000001, &RegEax, &RegEbx, &RegEcx, &RegEdx);
    VmxSupported = ((RegEcx & BIT5) != 0);
    SmxSupported = ((RegEcx & BIT6) != 0);

    DEBUG ((
      DEBUG_INFO,
      "CPU %a Leaf01 ECX=0x%08x EDX=0x%08x VMX=%u SMX=%u PCID=%u AES=%u RDRAND=%u\n",
      PhaseName,
      RegEcx,
      RegEdx,
      VmxSupported ? 1 : 0,
      SmxSupported ? 1 : 0,
      ((RegEcx & BIT17) != 0) ? 1 : 0,
      ((RegEcx & BIT25) != 0) ? 1 : 0,
      ((RegEcx & BIT30) != 0) ? 1 : 0
      ));
  }

  if (MaxStdLeaf >= 7U) {
    AsmCpuidEx (0x00000007, 0x00000000, &RegEax, &RegEbx, &RegEcx, &RegEdx);
    TmeSupported      = ((RegEcx & BIT13) != 0);
    ArchCapSupported  = ((RegEdx & BIT29) != 0);
    SpecCtrlSupported = ((RegEdx & (BIT26 | BIT27 | BIT31)) != 0);

    DEBUG ((
      DEBUG_INFO,
      "CPU %a Leaf07.0 EBX=0x%08x SGX=%u SMEP=%u INVPCID=%u RDSEED=%u SMAP=%u SHA=%u\n",
      PhaseName,
      RegEbx,
      ((RegEbx & BIT2) != 0) ? 1 : 0,
      ((RegEbx & BIT7) != 0) ? 1 : 0,
      ((RegEbx & BIT10) != 0) ? 1 : 0,
      ((RegEbx & BIT18) != 0) ? 1 : 0,
      ((RegEbx & BIT20) != 0) ? 1 : 0,
      ((RegEbx & BIT29) != 0) ? 1 : 0
      ));

    DEBUG ((
      DEBUG_INFO,
      "CPU %a Leaf07.0 ECX=0x%08x UMIP=%u PKU=%u OSPKE=%u CET_SS=%u TME=%u LA57=%u SGX_LC=%u\n",
      PhaseName,
      RegEcx,
      ((RegEcx & BIT2) != 0) ? 1 : 0,
      ((RegEcx & BIT3) != 0) ? 1 : 0,
      ((RegEcx & BIT4) != 0) ? 1 : 0,
      ((RegEcx & BIT7) != 0) ? 1 : 0,
      TmeSupported ? 1 : 0,
      ((RegEcx & BIT16) != 0) ? 1 : 0,
      ((RegEcx & BIT30) != 0) ? 1 : 0
      ));

    DEBUG ((
      DEBUG_INFO,
      "CPU %a Leaf07.0 EDX=0x%08x MD_CLEAR=%u CET_IBT=%u IBRS_IBPB=%u STIBP=%u L1D_FLUSH=%u ARCH_CAP=%u SSBD=%u\n",
      PhaseName,
      RegEdx,
      ((RegEdx & BIT10) != 0) ? 1 : 0,
      ((RegEdx & BIT20) != 0) ? 1 : 0,
      ((RegEdx & BIT26) != 0) ? 1 : 0,
      ((RegEdx & BIT27) != 0) ? 1 : 0,
      ((RegEdx & BIT28) != 0) ? 1 : 0,
      ArchCapSupported ? 1 : 0,
      ((RegEdx & BIT31) != 0) ? 1 : 0
      ));
  }

  if (MaxExtLeaf >= 0x80000001U) {
    AsmCpuid (0x80000001, &RegEax, &RegEbx, &RegEcx, &RegEdx);
    DEBUG ((
      DEBUG_INFO,
      "CPU %a ExtLeaf01 ECX=0x%08x EDX=0x%08x NX=%u Page1GB=%u RDTSCP=%u SVM=%u\n",
      PhaseName,
      RegEcx,
      RegEdx,
      ((RegEdx & BIT20) != 0) ? 1 : 0,
      ((RegEdx & BIT26) != 0) ? 1 : 0,
      ((RegEdx & BIT27) != 0) ? 1 : 0,
      ((RegEcx & BIT2) != 0) ? 1 : 0
      ));
  }

  if (MaxExtLeaf >= 0x80000008U) {
    AsmCpuid (0x80000008, &RegEax, &RegEbx, &RegEcx, &RegEdx);
    DEBUG ((
      DEBUG_INFO,
      "CPU %a AddressWidth PhysBits=%u LinearBits=%u\n",
      PhaseName,
      RegEax & 0xFFU,
      (RegEax >> 8) & 0xFFU
      ));
  }

  ApicBase = AsmReadMsr64 (MSR_IA32_APIC_BASE);
  DEBUG ((
    DEBUG_INFO,
    "CPU %a IA32_APIC_BASE=0x%016lx Base=0x%016lx BSP=%u Enable=%u x2APIC=%u\n",
    PhaseName,
    ApicBase,
    ApicBase & CPU_APIC_BASE_ADDR_MASK,
    ((ApicBase & CPU_APIC_BASE_BSP) != 0) ? 1 : 0,
    ((ApicBase & CPU_APIC_BASE_ENABLE) != 0) ? 1 : 0,
    ((ApicBase & CPU_APIC_BASE_X2APIC) != 0) ? 1 : 0
    ));

  DebugCtl = AsmReadMsr64 (MSR_IA32_DEBUGCTL);
  DEBUG ((
    DEBUG_INFO,
    "CPU %a IA32_DEBUGCTL=0x%016lx LBR=%u BTF=%u\n",
    PhaseName,
    DebugCtl,
    ((DebugCtl & BIT0) != 0) ? 1 : 0,
    ((DebugCtl & BIT1) != 0) ? 1 : 0
    ));

  if (IsIntel || VmxSupported || SmxSupported) {
    FeatureControl = AsmReadMsr64 (MSR_IA32_FEATURE_CONTROL);
    DEBUG ((
      DEBUG_INFO,
      "CPU %a IA32_FEATURE_CONTROL=0x%016lx Lock=%u VmxInSmx=%u VmxOutSmx=%u SenterGlobal=%u SgxGlobal=%u SgxLc=%u Lmce=%u\n",
      PhaseName,
      FeatureControl,
      ((FeatureControl & CPU_FEAT_CTRL_LOCK) != 0) ? 1 : 0,
      ((FeatureControl & CPU_FEAT_CTRL_VMX_IN_SMX) != 0) ? 1 : 0,
      ((FeatureControl & CPU_FEAT_CTRL_VMX_OUT_SMX) != 0) ? 1 : 0,
      ((FeatureControl & CPU_FEAT_CTRL_SENTER_GLOBAL) != 0) ? 1 : 0,
      ((FeatureControl & CPU_FEAT_CTRL_SGX_GLOBAL) != 0) ? 1 : 0,
      ((FeatureControl & CPU_FEAT_CTRL_SGX_LC) != 0) ? 1 : 0,
      ((FeatureControl & CPU_FEAT_CTRL_LMCE_ON) != 0) ? 1 : 0
      ));
  }

  if (SpecCtrlSupported) {
    SpecCtrl = AsmReadMsr64 (MSR_IA32_SPEC_CTRL);
    DEBUG ((
      DEBUG_INFO,
      "CPU %a IA32_SPEC_CTRL=0x%016lx IBRS=%u STIBP=%u SSBD=%u\n",
      PhaseName,
      SpecCtrl,
      ((SpecCtrl & BIT0) != 0) ? 1 : 0,
      ((SpecCtrl & BIT1) != 0) ? 1 : 0,
      ((SpecCtrl & BIT2) != 0) ? 1 : 0
      ));
  }

  if (ArchCapSupported) {
    ArchCap = AsmReadMsr64 (MSR_IA32_ARCH_CAPABILITIES);
    DEBUG ((
      DEBUG_INFO,
      "CPU %a IA32_ARCH_CAPABILITIES=0x%016lx RDCL_NO=%u IBRS_ALL=%u RSBA=%u SKIP_L1DFL=%u SSB_NO=%u MDS_NO=%u\n",
      PhaseName,
      ArchCap,
      ((ArchCap & BIT0) != 0) ? 1 : 0,
      ((ArchCap & BIT1) != 0) ? 1 : 0,
      ((ArchCap & BIT2) != 0) ? 1 : 0,
      ((ArchCap & BIT3) != 0) ? 1 : 0,
      ((ArchCap & BIT4) != 0) ? 1 : 0,
      ((ArchCap & BIT5) != 0) ? 1 : 0
      ));
  }

  if (TmeSupported) {
    TmeCap = AsmReadMsr64 (MSR_IA32_TME_CAPABILITY);
    TmeAct = AsmReadMsr64 (MSR_IA32_TME_ACTIVATE);
    DEBUG ((
      DEBUG_INFO,
      "CPU %a TME Capability=0x%016lx Activate=0x%016lx Lock=%u Enable=%u KeyIdBits=%u\n",
      PhaseName,
      TmeCap,
      TmeAct,
      ((TmeAct & BIT0) != 0) ? 1 : 0,
      ((TmeAct & BIT1) != 0) ? 1 : 0,
      (UINT32)((TmeAct >> 32) & 0x0FU)
      ));
  }

  MtrrCap = AsmReadMsr64 (MSR_IA32_MTRRCAP);
  DEBUG ((
    DEBUG_INFO,
    "CPU %a IA32_MTRRCAP=0x%016lx VarCount=%u Fixed=%u WC=%u SMRR=%u\n",
    PhaseName,
    MtrrCap,
    (UINT32)(MtrrCap & 0xFFU),
    ((MtrrCap & BIT8) != 0) ? 1 : 0,
    ((MtrrCap & BIT10) != 0) ? 1 : 0,
    ((MtrrCap & BIT11) != 0) ? 1 : 0
    ));

  if ((MtrrCap & BIT11) != 0) {
    SmrrBase = AsmReadMsr64 (MSR_IA32_SMRR_PHYSBASE);
    SmrrMask = AsmReadMsr64 (MSR_IA32_SMRR_PHYSMASK);
    DEBUG ((
      DEBUG_INFO,
      "CPU %a SMRR PhysBase=0x%016lx (Base=0x%08x Type=0x%02x) PhysMask=0x%016lx (Valid=%u)\n",
      PhaseName,
      SmrrBase,
      (UINT32)(SmrrBase & 0xFFFFF000ULL),
      (UINT32)(SmrrBase & 0xFFU),
      SmrrMask,
      ((SmrrMask & BIT11) != 0) ? 1 : 0
      ));
  }
}

/**
  Collect and log CPU identification, control registers, CPUID security
  capabilities, and architectural security MSRs.

  @param[in] PhaseName  Short ASCII label identifying the firmware phase.
**/
VOID
EFIAPI
AnalyzeCpuSecurity (
  IN CONST CHAR8  *PhaseName
  )
{
  UINT32   MaxStdLeaf;
  UINT32   MaxExtLeaf;
  BOOLEAN  IsIntel;

  MaxStdLeaf = 0;
  MaxExtLeaf = 0;
  IsIntel    = FALSE;

  AnalyzeCpuIdentification (PhaseName, &MaxStdLeaf, &MaxExtLeaf, &IsIntel);
  AnalyzeControlRegisters (PhaseName);
  AnalyzeCpuSecurityCapabilities (PhaseName, MaxStdLeaf, MaxExtLeaf, IsIntel);
}
