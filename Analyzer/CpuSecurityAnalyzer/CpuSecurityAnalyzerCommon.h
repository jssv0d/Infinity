/** @file
  Common definitions and declarations for the CPU Security Analyzer.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#ifndef CPU_SECURITY_ANALYZER_COMMON_H_
#define CPU_SECURITY_ANALYZER_COMMON_H_

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>

//
// Architectural MSR addresses.
//
#define MSR_IA32_PLATFORM_ID        0x00000017U
#define MSR_IA32_APIC_BASE          0x0000001BU
#define MSR_IA32_FEATURE_CONTROL    0x0000003AU
#define MSR_IA32_SPEC_CTRL          0x00000048U
#define MSR_IA32_BIOS_SIGN_ID       0x0000008BU
#define MSR_IA32_MTRRCAP            0x000000FEU
#define MSR_IA32_ARCH_CAPABILITIES  0x0000010AU
#define MSR_IA32_MISC_ENABLE        0x000001A0U
#define MSR_IA32_DEBUGCTL           0x000001D9U
#define MSR_IA32_SMRR_PHYSBASE      0x000001F2U
#define MSR_IA32_SMRR_PHYSMASK      0x000001F3U
#define MSR_IA32_TME_CAPABILITY     0x00000981U
#define MSR_IA32_TME_ACTIVATE       0x00000982U
#define MSR_IA32_EFER               0xC0000080U

//
// CR0 bit definitions.
//
#define CPU_CR0_PE  BIT0
#define CPU_CR0_MP  BIT1
#define CPU_CR0_EM  BIT2
#define CPU_CR0_TS  BIT3
#define CPU_CR0_WP  BIT16
#define CPU_CR0_AM  BIT18
#define CPU_CR0_NW  BIT29
#define CPU_CR0_CD  BIT30
#define CPU_CR0_PG  BIT31

//
// CR4 bit definitions.
//
#define CPU_CR4_VME         BIT0
#define CPU_CR4_PAE         BIT5
#define CPU_CR4_MCE         BIT6
#define CPU_CR4_PGE         BIT7
#define CPU_CR4_OSFXSR      BIT9
#define CPU_CR4_VMXE        BIT13
#define CPU_CR4_SMXE        BIT14
#define CPU_CR4_FSGSBASE    BIT16
#define CPU_CR4_PCIDE       BIT17
#define CPU_CR4_OSXSAVE     BIT18
#define CPU_CR4_SMEP        BIT20
#define CPU_CR4_SMAP        BIT21
#define CPU_CR4_PKE         BIT22
#define CPU_CR4_CET         BIT23
#define CPU_CR4_PKS         BIT24

//
// IA32_EFER bit definitions.
//
#define CPU_EFER_SCE   BIT0
#define CPU_EFER_LME   BIT8
#define CPU_EFER_LMA   BIT10
#define CPU_EFER_NXE   BIT11
#define CPU_EFER_SVME  BIT12

//
// IA32_FEATURE_CONTROL bit definitions.
//
#define CPU_FEAT_CTRL_LOCK          BIT0
#define CPU_FEAT_CTRL_VMX_IN_SMX    BIT1
#define CPU_FEAT_CTRL_VMX_OUT_SMX   BIT2
#define CPU_FEAT_CTRL_SENTER_GLOBAL BIT15
#define CPU_FEAT_CTRL_SGX_LC        BIT17
#define CPU_FEAT_CTRL_SGX_GLOBAL    BIT18
#define CPU_FEAT_CTRL_LMCE_ON       BIT20

//
// IA32_APIC_BASE bit definitions.
//
#define CPU_APIC_BASE_BSP     BIT8
#define CPU_APIC_BASE_X2APIC  BIT10
#define CPU_APIC_BASE_ENABLE  BIT11
#define CPU_APIC_BASE_ADDR_MASK  0xFFFFFF000ULL

/**
  Collect and log CPU identification, control registers, CPUID security
  capabilities, and architectural security MSRs.

  @param[in] PhaseName  Short ASCII label identifying the firmware phase
                        (for example, "PEI" or "DXE").
**/
VOID
EFIAPI
AnalyzeCpuSecurity (
  IN CONST CHAR8  *PhaseName
  );

#endif
